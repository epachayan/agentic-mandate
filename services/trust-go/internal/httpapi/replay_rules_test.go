package httpapi

import (
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/policy"
)

// CXR-26: an idempotent replay is still subject to the kill switch, and a key is bound to the
// token subject: another user's token cannot fetch the stored certificate.
func TestReplayHonoursKillSwitchAndSubject(t *testing.T) {
	h := newHarness(t)
	h.issueRun(t, "u-rp", "run_rp")
	key := "run:run_rp:u-rp"
	if r := h.call("POST", "/v1/agents", orch, h.token("u-other", "mandate-agent", ScopeIssue), key, runBody("run_rp")); r.status != 422 || r.problem() != "idempotency_key_reused" {
		t.Fatalf("same key and body under another user's token: %d %s", r.status, r.raw)
	}
	anyTok := h.token("op", "mandate-operator", ScopeRevokeAny)
	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if k := h.call("POST", "/v1/revocations", operator, anyTok, "rev:kill-rp", map[string]any{"by": "sub", "value": "u-rp", "reason": "x", "block_until": until}); k.status != 200 {
		t.Fatalf("kill switch: %d %s", k.status, k.raw)
	}
	if r := h.call("POST", "/v1/agents", orch, h.token("u-rp", "mandate-agent", ScopeIssue), key, runBody("run_rp")); r.status != 403 || r.problem() != policy.PrincipalBlocked {
		t.Fatalf("replay for a blocked user: %d %s", r.status, r.raw)
	}
}
