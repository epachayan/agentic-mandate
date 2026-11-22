package httpapi

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/revoke"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

// raceStore runs a hook once, right after the call the race window opens on.
type raceStore struct {
	store.Store
	once       sync.Once
	afterBlock func()
	afterCerts func()
}

func (r *raceStore) Blocked(ctx context.Context, sub, workload string, now time.Time) (bool, error) {
	b, err := r.Store.Blocked(ctx, sub, workload, now)
	if r.afterBlock != nil {
		r.once.Do(r.afterBlock)
	}
	return b, err
}

func (r *raceStore) Certs(ctx context.Context, by, value string, now time.Time) ([]store.Certificate, error) {
	c, err := r.Store.Certs(ctx, by, value, now)
	if r.afterCerts != nil {
		r.once.Do(r.afterCerts)
	}
	return c, err
}

// CXR-01: an operator kill switch that commits after the issue's gate check but before minting
// must still refuse the certificate.
func TestKillSwitchCommittedAfterGateRefusesIssue(t *testing.T) {
	h := newHarness(t)
	rs := &raceStore{Store: h.st}
	h.api.Store = rs
	h.api.Revoker = &revoke.Service{Store: rs, Key: h.jwk, Issuer: "https://trust-authority.mandate.internal"}
	rs.afterBlock = func() {
		r := revoke.Request{By: store.BySub, Value: "u-race", Reason: "fraud"}
		op := revoke.Caller{Workload: operator, ClientID: "mandate-operator", Sub: "op", Any: true}
		h.api.Revoker.ApplyDefaults(&r)
		serials, ref, err := h.api.Revoker.Targets(context.Background(), op, r)
		if err != nil || ref != nil {
			t.Errorf("targets: %v %v", err, ref)
		}
		if _, _, err := h.api.Revoker.Commit(context.Background(), op, r, serials, operator, "rev:race", "fp"); err != nil {
			t.Errorf("commit: %v", err)
		}
	}
	x := h.call("POST", "/v1/agents", orch, h.token("u-race", "mandate-agent", ScopeIssue), "run:race", runBody("run_race"))
	if x.status != http.StatusForbidden || x.problem() != policy.PrincipalBlocked {
		t.Fatalf("issue racing a kill switch: %d %s", x.status, x.raw)
	}
}

// CXR-01: a certificate committed after the revocation resolved its targets is revoked as well.
func TestCertificateIssuedDuringRevocationIsRevoked(t *testing.T) {
	h := newHarness(t)
	rs := &raceStore{Store: h.st}
	h.api.Store = rs
	h.api.Revoker = &revoke.Service{Store: rs, Key: h.jwk, Issuer: "https://trust-authority.mandate.internal"}
	late := store.Certificate{Serial: "1a7e", Kind: "run", Subject: "u-late", Workload: orch, RunID: "run_late", IssuedAt: time.Now(),
		NotAfter: time.Now().Add(30 * time.Minute), DER: []byte{0x30, 0x00}}
	rs.afterCerts = func() {
		if err := h.st.Issue(context.Background(), late, store.IdempotencyRecord{Workload: orch, Key: "late", Fingerprint: "fp", Status: 201, Body: []byte("{}")},
			audit.Entry{At: time.Now(), Action: audit.ActionIssue, Outcome: audit.OutcomeOK}); err != nil {
			t.Errorf("late issue: %v", err)
		}
	}
	anyTok := h.token("op", "mandate-operator", ScopeRevokeAny)
	r := h.call("POST", "/v1/revocations", operator, anyTok, "rev:late", map[string]any{"by": "sub", "value": "u-late", "reason": "fraud"})
	if r.status != 200 {
		t.Fatalf("revoke: %d %s", r.status, r.raw)
	}
	if ok, _ := h.st.IsRevoked(context.Background(), late.Serial); !ok {
		t.Fatal("a certificate committed during the revocation must be revoked")
	}
	if got := r.body["serials"].([]any); len(got) != 1 || got[0] != late.Serial {
		t.Fatalf("the response must list it: %v", got)
	}
}
