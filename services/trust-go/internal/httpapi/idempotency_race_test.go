package httpapi

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

// CXR-02: 20 parallel identical issue requests with one key give one certificate and 20 identical
// response bodies; a different body under the key is still 422.
func TestParallelSameKeyIssueGivesOneCertificate(t *testing.T) {
	h := newHarness(t)
	b := &barrierStore{Store: h.st, n: 20, release: make(chan struct{})}
	h.api.Store = b
	tok := h.token("u-par", "mandate-agent", ScopeIssue)
	var wg sync.WaitGroup
	var mu sync.Mutex
	bodies := map[string]int{}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := h.call("POST", "/v1/agents", orch, tok, "run:parallel", runBody("run_parallel"))
			mu.Lock()
			defer mu.Unlock()
			if r.status != 201 && r.status != 200 {
				t.Errorf("status %d %s", r.status, r.raw)
			}
			bodies[string(r.raw)]++
		}()
	}
	wg.Wait()
	live, _ := h.st.Certs(context.Background(), store.ByRunID, "run_parallel", time.Now())
	if len(live) != 1 || len(bodies) != 1 {
		t.Fatalf("certificates %d, distinct bodies %d", len(live), len(bodies))
	}
	other := runBody("run_parallel")
	other["ttl_seconds"] = 600
	if r := h.call("POST", "/v1/agents", orch, tok, "run:parallel", other); r.status != 422 || r.problem() != "idempotency_key_reused" {
		t.Fatalf("different body: %d %s", r.status, r.raw)
	}
}

// barrierStore holds every idempotency lookup until n requests have made one, so all of them
// see "no prior record" and race into Issue together.
type barrierStore struct {
	store.Store
	mu      sync.Mutex
	n, seen int
	release chan struct{}
}

func (b *barrierStore) Idempotency(ctx context.Context, workload, key string) (*store.IdempotencyRecord, error) {
	got, err := b.Store.Idempotency(ctx, workload, key)
	b.mu.Lock()
	b.seen++
	if b.seen == b.n {
		close(b.release)
	}
	b.mu.Unlock()
	select {
	case <-b.release:
	case <-time.After(5 * time.Second):
	}
	return got, err
}
