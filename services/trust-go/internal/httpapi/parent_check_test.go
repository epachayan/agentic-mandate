package httpapi

import (
	"testing"

	"github.com/epachayan/agentic-mandate/libs/go/delegation"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
)

// CXR-27: the parent check uses the authority's own revocation state for every serial in the
// presented chain (contracts section 7), so a revoked intermediate stops payment issuance.
func TestParentCheckHonoursIntermediateRevocation(t *testing.T) {
	h := newHarness(t)
	run := h.issueRun(t, "u-int", "run_int")
	anyTok := h.token("op", "mandate-operator", ScopeRevokeAny)
	inter := delegation.SerialHex(h.pki.Inter.SerialNumber)
	if r := h.call("POST", "/v1/revocations", operator, anyTok, "rev:intermediate", map[string]any{"by": "serial", "value": inter, "reason": "rotate"}); r.status != 200 {
		t.Fatalf("revoke intermediate: %d %s", r.status, r.raw)
	}
	r := h.call("POST", "/v1/agents", orch, h.token("u-int", "mandate-agent", ScopeIssue), "pay:run_int:1", h.payBody(run, 1000))
	if r.status != 422 || r.problem() != policy.ParentInvalid {
		t.Fatalf("payment under a revoked intermediate: %d %s", r.status, r.raw)
	}
}
