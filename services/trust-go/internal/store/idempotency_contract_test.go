package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

// CXR-02: 20 parallel issues with one key and one fingerprint store exactly one certificate; every
// loser gets the winner's stored response (ReplayError), never a second certificate.
func TestParallelSameKeyIssueStoresOneCertificate(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			var wg sync.WaitGroup
			var mu sync.Mutex
			wins, bodies := 0, map[string]int{}
			for i := 0; i < 20; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					c := cert(fmt.Sprintf("p%02d", i), "run", "run_par", "")
					id := IdempotencyRecord{Workload: "w", Key: "same-key", Fingerprint: "same-fp", Status: 201, Body: []byte(fmt.Sprintf(`{"serial":"%s"}`, c.Serial))}
					err := s.Issue(ctx, c, id, entry(audit.ActionIssue, c.Serial))
					mu.Lock()
					defer mu.Unlock()
					var rep *ReplayError
					switch {
					case err == nil:
						wins++
						bodies[string(id.Body)]++
					case errors.As(err, &rep):
						bodies[string(rep.Record.Body)]++
					default:
						t.Error(err)
					}
				}(i)
			}
			wg.Wait()
			live, _ := s.Certs(ctx, ByRunID, "run_par", t0)
			if wins != 1 || len(live) != 1 || len(bodies) != 1 {
				t.Fatalf("wins %d, stored %d, distinct responses %d", wins, len(live), len(bodies))
			}
			if err := s.Issue(ctx, cert("p99", "run", "run_par", ""), idem("same-key", "other-fp"), entry(audit.ActionIssue, "p99")); !errors.Is(err, ErrIdempotencyConflict) {
				t.Fatalf("different body under the key: %v", err)
			}
		})
	}
}

// CXR-02 for revocations: parallel identical revocations commit one revocation and one event.
func TestParallelSameKeyRevokeCommitsOnce(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if err := s.Issue(ctx, cert("q1", "run", "run_q", ""), idem("q-issue", "fp"), entry(audit.ActionIssue, "q1")); err != nil {
				t.Fatal(err)
			}
			before, _ := s.Audit(ctx)
			var wg sync.WaitGroup
			for i := 0; i < 20; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					r := Revocation{ID: "rev_q", By: BySerial, Value: "q1", At: t0}
					_, err := s.Revoke(ctx, r, []string{"q1"}, idem("q-rev", "fp"), entry(audit.ActionRevoke, "q1"), evt)
					var rep *ReplayError
					if err != nil && !errors.As(err, &rep) {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			after, _ := s.Audit(ctx)
			if len(after)-len(before) != 1 {
				t.Fatalf("one revocation must be committed, audit grew by %d", len(after)-len(before))
			}
		})
	}
}
