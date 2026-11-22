package httpapi

import (
	"context"
	"testing"

	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

type fullRun struct{ store.Store }

func (fullRun) NextPayment(context.Context, string, string) (int, error) { return 1000, nil }

// CXR-17: the 999 cap uses the allocated number, so the thousandth payment certificate is refused.
func TestPaymentCapUsesAllocatedNumber(t *testing.T) {
	h := newHarness(t)
	run := h.issueRun(t, "u-cap", "run_cap")
	h.api.Store = fullRun{h.st}
	r := h.call("POST", "/v1/agents", orch, h.token("u-cap", "mandate-agent", ScopeIssue), "pay:run_cap:1", h.payBody(run, 1000))
	if r.status != 400 || r.problem() != policy.InvalidRequest {
		t.Fatalf("payment beyond the cap: %d %s", r.status, r.raw)
	}
}
