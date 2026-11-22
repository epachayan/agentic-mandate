package httpapi

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/gateway/internal/mail"
	"github.com/epachayan/agentic-mandate/libs/go/delegation"
)

// API-level tests of the delegation gate (CX-3). The certificates are the golden vectors'
// (contracts/testdata/delegation-vectors.json): the gate gets each vector's clock, peer, revocation
// list and bundle, and the token carries the vector's sub.

type gwVector struct {
	ID           string `json:"id"`
	Expected     string `json:"expected"`
	ExpectedRule string `json:"expected_rule"`
	Header       string `json:"header"`
	Now          int64  `json:"now"`
	Revocation   struct {
		Serials  []string `json:"serials"`
		IssuedAt int64    `json:"issued_at"`
	} `json:"revocation"`
	MaxStaleness int    `json:"max_staleness_seconds"`
	Peer         string `json:"peer_spiffe_id"`
	Sub          string `json:"token_sub"`
	Request      struct {
		Scope   string          `json:"scope"`
		Payment json.RawMessage `json:"payment"`
	} `json:"request"`
	Bundle string `json:"trust_bundle_pem"`
}

type gwVectors struct {
	Bundle  string     `json:"trust_bundle_pem"`
	Vectors []gwVector `json:"vectors"`
}

func loadGatewayVectors(t *testing.T) gwVectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "contracts", "testdata", "delegation-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vf gwVectors
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	return vf
}

func (vf gwVectors) byID(t *testing.T, id string) gwVector {
	for _, v := range vf.Vectors {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("no vector %s", id)
	return gwVector{}
}

type staticRevocations struct{ r delegation.Revocation }

func (s *staticRevocations) Snapshot() delegation.Revocation { return s.r }

// gate builds the gate a vector describes; peer is what the mTLS layer would report.
func (vf gwVectors) gate(t *testing.T, v gwVector, mode DelegationMode) (*DelegationGate, *staticRevocations) {
	t.Helper()
	bundle := vf.Bundle
	if v.Bundle != "" {
		bundle = v.Bundle
	}
	roots, inters, err := delegation.SplitBundle([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	rev := &staticRevocations{delegation.Revocation{Serials: map[string]bool{}, IssuedAt: time.Unix(v.Revocation.IssuedAt, 0)}}
	for _, s := range v.Revocation.Serials {
		rev.r.Serials[s] = true
	}
	now := time.Unix(v.Now, 0)
	return &DelegationGate{Mode: mode, Roots: roots, Intermediates: inters, Revocations: rev, MaxStaleness: time.Duration(v.MaxStaleness) * time.Second,
		Now: func() time.Time { return now }, Peer: func(*http.Request) string { return v.Peer }}, rev
}

// serve sends one request through the internal handler built with gate g.
func serve(h *harness, g *DelegationGate, method, path, token, header string, body any) (int, map[string]any) {
	h.api.Delegation = g
	h.api.Gmail = &mail.Gmail{Store: h.st, Now: time.Now} // not connected: a reached handler answers 409
	defer func() { h.api.Delegation = nil }()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", "run-gw:approval")
	if header != "" {
		req.Header.Set(delegation.HeaderName, header)
	}
	rec := httptest.NewRecorder()
	h.api.Internal().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func problemType(out map[string]any) string {
	s, _ := out["type"].(string)
	return strings.TrimPrefix(s, "https://errors.mandate.internal/")
}

func isDelegationReject(code int, out map[string]any) bool {
	return code == http.StatusForbidden && strings.HasPrefix(problemType(out), "delegation_")
}

type route struct {
	method, path, scope string
	body                any
}

func gatewayRoutes() []route {
	return []route{
		{"GET", "/v1/mail/messages?q=bill", "mail:read", nil},
		{"GET", "/v1/mail/messages/m1", "mail:read", nil},
		{"POST", "/v1/connections/google", "mail:read", map[string]any{}},
		{"POST", "/v1/approvals", "approvals:request", map[string]any{"correlation_id": "run-gw", "intent": map[string]any{}}},
		{"POST", "/v1/notifications", "notify:send", map[string]any{"idempotency_key": "run-gw:reply", "text": "hi", "channels": []string{"whatsapp"}}},
	}
}

// TestEveryMailVectorThroughTheGateway: every golden vector that asks for mail:read is sent to
// GET /v1/mail/messages in enforce. Accepted vectors reach the handler; every other vector is a 403
// whose detail names exactly the vector's expected reason. This covers each rule at the API.
func TestEveryMailVectorThroughTheGateway(t *testing.T) {
	vf := loadGatewayVectors(t)
	h := newHarness(t)
	rules := map[string]bool{}
	n := 0
	for _, v := range vf.Vectors {
		if v.Request.Scope != "mail:read" || len(v.Request.Payment) > 0 && string(v.Request.Payment) != "null" {
			continue
		}
		n++
		g, _ := vf.gate(t, v, DelegationEnforce)
		code, out := serve(h, g, "GET", "/v1/mail/messages?q=bill", h.token("mail:read", map[string]any{"sub": v.Sub}), v.Header, nil)
		if v.Expected == "accept" {
			if code != http.StatusConflict || problemType(out) != "mail_not_connected" {
				t.Errorf("%s: accepted vector did not reach the handler: %d %v", v.ID, code, out)
			}
			continue
		}
		rules[v.ExpectedRule] = true
		want := "delegation_invalid"
		if v.Expected == delegation.Revoked || v.Expected == delegation.RevocationStale {
			want = "delegation_revoked"
		}
		detail, _ := out["detail"].(string)
		if code != http.StatusForbidden || problemType(out) != want || !strings.Contains(detail, "("+v.Expected+")") {
			t.Errorf("%s: want 403 %s (%s), got %d %s %q", v.ID, want, v.Expected, code, problemType(out), detail)
		}
	}
	for _, r := range []string{"R1", "R2", "R3", "R4", "R5", "R6", "R7", "R9", "R10", "R11"} {
		if !rules[r] {
			t.Errorf("no mail:read vector exercises %s at the API", r)
		}
	}
	if n < 50 {
		t.Fatalf("only %d mail vectors", n)
	}
	t.Logf("%d mail:read vectors through GET /v1/mail/messages", n)
}

// TestObserveNeverRejects: the same vectors in observe all reach the handler.
func TestObserveNeverRejects(t *testing.T) {
	vf := loadGatewayVectors(t)
	h := newHarness(t)
	for _, v := range vf.Vectors {
		if v.Request.Scope != "mail:read" {
			continue
		}
		g, _ := vf.gate(t, v, DelegationObserve)
		code, out := serve(h, g, "GET", "/v1/mail/messages?q=bill", h.token("mail:read", map[string]any{"sub": v.Sub}), v.Header, nil)
		if isDelegationReject(code, out) || code != http.StatusConflict {
			t.Fatalf("%s: observe changed the outcome: %d %v", v.ID, code, out)
		}
	}
	accept := vf.byID(t, "accept_run")
	g, _ := vf.gate(t, accept, DelegationObserve)
	if code, out := serve(h, g, "GET", "/v1/mail/messages?q=bill", h.token("mail:read", map[string]any{"sub": accept.Sub}), "", nil); code != http.StatusConflict {
		t.Fatalf("observe without a header: %d %v", code, out)
	}
}

// TestEachRunRouteChecksItsScopeAndBindings: on every run route, a valid run certificate is
// let through, and in enforce a missing header, another peer, another sub, a payment certificate
// (no such scope) and a revoked or stale list are refused before the handler.
func TestEachRunRouteChecksItsScopeAndBindings(t *testing.T) {
	vf := loadGatewayVectors(t)
	run := vf.byID(t, "accept_run")
	pay := vf.byID(t, "accept_payment")
	h := newHarness(t)
	h.webhook(textWebhook("wamid.GW1", "919800000001", "pay")) // opens the 24 h window for prompts
	leaf := runSerial(t, vf, run)
	for _, rt := range gatewayRoutes() {
		tok := h.token(rt.scope, map[string]any{"sub": run.Sub})
		g, _ := vf.gate(t, run, DelegationEnforce)
		if code, out := serve(h, g, rt.method, rt.path, tok, run.Header, rt.body); isDelegationReject(code, out) {
			t.Fatalf("%s %s: valid run certificate refused: %d %v", rt.method, rt.path, code, out)
		}
		cases := []struct {
			name, want, reason string
			header             string
			tok                string
			mutate             func(*DelegationGate, *staticRevocations)
		}{
			{"no header", "delegation_missing", "missing", "", tok, nil},
			{"another peer", "delegation_invalid", delegation.PeerMismatch, run.Header, tok, func(g *DelegationGate, _ *staticRevocations) {
				g.Peer = func(*http.Request) string { return "spiffe://mandate.internal/ns/mandate/sa/bank-agent" }
			}},
			{"no mTLS peer", "delegation_invalid", delegation.PeerMismatch, run.Header, tok, func(g *DelegationGate, _ *staticRevocations) { g.Peer = nil }},
			{"another sub", "delegation_invalid", delegation.SubMismatch, run.Header, h.token(rt.scope, map[string]any{"sub": "someone-else"}), nil},
			{"payment certificate", "delegation_invalid", delegation.ScopeMissing, pay.Header, tok, nil},
			{"revoked", "delegation_revoked", delegation.Revoked, run.Header, tok, func(_ *DelegationGate, r *staticRevocations) { r.r.Serials[leaf] = true }},
			{"stale list", "delegation_revoked", delegation.RevocationStale, run.Header, tok, func(_ *DelegationGate, r *staticRevocations) {
				r.r.IssuedAt = r.r.IssuedAt.Add(-time.Hour)
			}},
			{"unconfigured", "delegation_invalid", "unconfigured", run.Header, tok, func(g *DelegationGate, _ *staticRevocations) { g.Roots = nil }},
		}
		for _, c := range cases {
			g, rev := vf.gate(t, run, DelegationEnforce)
			if c.mutate != nil {
				c.mutate(g, rev)
			}
			code, out := serve(h, g, rt.method, rt.path, c.tok, c.header, rt.body)
			detail, _ := out["detail"].(string)
			if code != http.StatusForbidden || problemType(out) != c.want || !strings.Contains(detail, "("+c.reason+")") {
				t.Errorf("%s %s, %s: want 403 %s (%s), got %d %s %q", rt.method, rt.path, c.name, c.want, c.reason, code, problemType(out), detail)
			}
			// the same request in observe is let through
			g.Mode = DelegationObserve
			if code, out := serve(h, g, rt.method, rt.path, c.tok, c.header, rt.body); isDelegationReject(code, out) {
				t.Errorf("%s %s, %s: observe rejected: %d %v", rt.method, rt.path, c.name, code, out)
			}
		}
	}
}

// TestRevokedRunCannotReadMail is the kill switch at the gateway: the same certificate reads mail
// until its serial is on the list, then mail reads and approval requests are refused.
func TestRevokedRunCannotReadMail(t *testing.T) {
	vf := loadGatewayVectors(t)
	run := vf.byID(t, "accept_run")
	h := newHarness(t)
	g, rev := vf.gate(t, run, DelegationEnforce)
	tok := h.token("mail:read", map[string]any{"sub": run.Sub})
	if code, out := serve(h, g, "GET", "/v1/mail/messages?q=bill", tok, run.Header, nil); code != http.StatusConflict {
		t.Fatalf("before revocation: %d %v", code, out)
	}
	rev.r.Serials[runSerial(t, vf, run)] = true
	for _, rt := range gatewayRoutes() {
		code, out := serve(h, g, rt.method, rt.path, h.token(rt.scope, map[string]any{"sub": run.Sub}), run.Header, rt.body)
		if code != http.StatusForbidden || problemType(out) != "delegation_revoked" {
			t.Fatalf("%s %s after revocation: %d %v", rt.method, rt.path, code, out)
		}
	}
}

// TestEachRouteAsksForItsOwnScope: a notify-only run certificate (a run classified as anything but
// pay_bill) may send the reply, but cannot read mail or ask for an approval.
func TestEachRouteAsksForItsOwnScope(t *testing.T) {
	vf := loadGatewayVectors(t)
	notifyOnly := vf.byID(t, "r11_scope_missing")
	h := newHarness(t)
	for _, rt := range gatewayRoutes() {
		g, _ := vf.gate(t, notifyOnly, DelegationEnforce)
		code, out := serve(h, g, rt.method, rt.path, h.token(rt.scope, map[string]any{"sub": notifyOnly.Sub}), notifyOnly.Header, rt.body)
		detail, _ := out["detail"].(string)
		switch rt.scope {
		case "notify:send":
			if isDelegationReject(code, out) {
				t.Errorf("%s %s: notify-only certificate refused for its own scope: %d %v", rt.method, rt.path, code, out)
			}
		default:
			if code != http.StatusForbidden || !strings.Contains(detail, "("+delegation.ScopeMissing+")") {
				t.Errorf("%s %s: notify-only certificate let through for %s: %d %v", rt.method, rt.path, rt.scope, code, out)
			}
		}
	}
}

func TestOffAndNilGateDoNotCheck(t *testing.T) {
	vf := loadGatewayVectors(t)
	run := vf.byID(t, "accept_run")
	h := newHarness(t)
	g, _ := vf.gate(t, run, DelegationOff)
	g.Roots = nil
	for _, gate := range []*DelegationGate{nil, g} {
		if code, out := serve(h, gate, "GET", "/v1/mail/messages?q=bill", h.token("mail:read", nil), "", nil); code != http.StatusConflict {
			t.Fatalf("gate %v: %d %v", gate, code, out)
		}
	}
	// the token scope is still checked first, whatever the delegation
	g2, _ := vf.gate(t, run, DelegationEnforce)
	if code, _ := serve(h, g2, "GET", "/v1/mail/messages?q=bill", h.token("notify:send", map[string]any{"sub": run.Sub}), run.Header, nil); code != http.StatusForbidden {
		t.Fatalf("token without mail:read: %d", code)
	}
}

func TestPeerSPIFFEIDComesFromTheVerifiedClientCertificate(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if PeerSPIFFEID(r) != "" {
		t.Fatal("no TLS must mean no peer")
	}
	id, _ := url.Parse("spiffe://mandate.internal/ns/mandate/sa/orchestrator")
	other, _ := url.Parse("https://example.com/x")
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{other, id}}}}
	if got := PeerSPIFFEID(r); got != id.String() {
		t.Fatalf("peer %q", got)
	}
}

func TestParseDelegationMode(t *testing.T) {
	for in, want := range map[string]DelegationMode{"off": DelegationOff, "": DelegationObserve, "observe": DelegationObserve, " Enforce ": DelegationEnforce} {
		if got, err := ParseDelegationMode(in); err != nil || got != want {
			t.Fatalf("%q: %v %v", in, got, err)
		}
	}
	if _, err := ParseDelegationMode("enforced"); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

func runSerial(t *testing.T, vf gwVectors, v gwVector) string {
	t.Helper()
	g, rev := vf.gate(t, v, DelegationEnforce)
	res := delegation.Verify(delegation.Input{Header: v.Header, Roots: g.Roots, Intermediate: g.Intermediates, Now: g.Now(), Revocation: rev.r,
		MaxStaleness: g.MaxStaleness, PeerID: v.Peer, TokenSub: v.Sub, Request: delegation.Request{Scope: "mail:read"}})
	if !res.OK || len(res.Serials) == 0 {
		t.Fatalf("%s does not verify: %s", v.ID, res.Reason)
	}
	return res.Serials[0]
}
