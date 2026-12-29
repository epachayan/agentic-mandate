package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"testing"
)

const monitor = "spiffe://mandate.internal/ns/mandate/sa/audit-monitor"

// TestMonitorReadsOnlyTreeHeadsAndConsistency: the monitor identity gets signed tree heads and
// consistency proofs, and nothing else, even with a token that other callers could use.
func TestMonitorReadsOnlyTreeHeadsAndConsistency(t *testing.T) {
	h := newHarness(t)
	h.keys[monitor], _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	h.api.Monitors = []string{monitor}
	token := h.token("user-1", "mandate-agent", "delegations:issue", "delegations:revoke", "delegations:revoke_any")
	if r := h.call(http.MethodPost, "/v1/agents", orch, token, "monitor-seed", map[string]any{"kind": "run", "run_id": "run-mon", "scopes": []string{"mail:read"}}); r.status != http.StatusCreated {
		t.Fatalf("seed: %d %s", r.status, r.raw)
	}
	size, _, err := h.st.AuditHead(t.Context())
	if err != nil || size < 1 {
		t.Fatalf("log size %d, %v", size, err)
	}
	consistency := fmt.Sprintf("/v1/audit/consistency?first=1&second=%d", size)
	for _, path := range []string{"/v1/audit/checkpoint", consistency} {
		if r := h.call(http.MethodGet, path, monitor, "", "", nil); r.status != http.StatusOK {
			t.Errorf("monitor GET %s: %d %s", path, r.status, r.raw)
		}
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/v1/audit/proof?serial=01"},
		{http.MethodGet, "/v1/audit/inclusion?seq=1&tree_size=1"},
		{http.MethodGet, "/v1/revocations"},
		{http.MethodGet, "/.well-known/jwks.json"},
		{http.MethodGet, "/v1/audit/checkpoint/../inclusion?seq=1&tree_size=1"},
		{http.MethodGet, "/no-such-route"},
		{http.MethodPost, "/v1/audit/checkpoint"},
		{http.MethodPost, "/v1/agents"},
		{http.MethodPost, "/v1/agents/abc:renew"},
		{http.MethodPost, "/v1/revocations"},
	} {
		r := h.call(c.method, c.path, monitor, token, "monitor-key-1", map[string]any{"by": "sub", "value": "user-1"})
		if r.status != http.StatusForbidden || r.problem() != "monitor_read_only" {
			t.Errorf("monitor %s %s: %d %s", c.method, c.path, r.status, r.raw)
		}
	}
	if r := h.call(http.MethodGet, "/v1/audit/inclusion?seq=1&tree_size=1", gateway, "", "", nil); r.status != http.StatusOK {
		t.Errorf("other callers are unchanged: %d %s", r.status, r.raw)
	}
}
