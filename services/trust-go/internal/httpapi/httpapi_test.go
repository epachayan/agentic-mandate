package httpapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/delegation"
	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/ca"
	"github.com/epachayan/agentic-mandate/trust/internal/keys"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/revoke"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
	"github.com/epachayan/agentic-mandate/trust/internal/testpki"
)

const (
	orch     = "spiffe://mandate.internal/ns/mandate/sa/orchestrator"
	gateway  = "spiffe://mandate.internal/ns/mandate/sa/gateway"
	operator = "spiffe://mandate.internal/ns/mandate/sa/trust-operator"
	issuer   = "https://kc/realms/mandate"
)

var allScopes = []string{"approvals:request", "mail:read", "notify:send", "payees:read", "payments:initiate"}

type harness struct {
	t      *testing.T
	srv    *httptest.Server
	api    *Server
	st     *store.Memory
	pki    *testpki.PKI
	tokKey *ecdsa.PrivateKey
	keys   map[string]*ecdsa.PrivateKey // SVID key per peer
	jwk    *keys.JWSKey
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, pki: testpki.New(t), st: store.NewMemory(), keys: map[string]*ecdsa.PrivateKey{}}
	h.tokKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &h.tokKey.PublicKey, KeyID: "kc1", Algorithm: "ES256", Use: "sig"}}})
	}))
	t.Cleanup(jwks.Close)
	for _, p := range []string{orch, gateway, operator} {
		h.keys[p], _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	authority, err := ca.New(h.pki.Inter, h.pki.InterKey)
	if err != nil {
		t.Fatal(err)
	}
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	h.jwk, _ = keys.New(sk, "")
	pol := policy.Default()
	pol.WorkloadScopes = map[string][]string{orch: allScopes, gateway: {"notify:send"}}
	h.api = &Server{
		Store: h.st, CA: authority, Policy: pol,
		Revoker:     &revoke.Service{Store: h.st, Key: h.jwk, Issuer: "https://trust-authority.mandate.internal"},
		Checkpoints: &audit.Checkpointer{Log: h.st, Key: h.jwk, Issuer: "https://trust-authority.mandate.internal"},
		Validator: auth.NewValidator(auth.Config{Issuer: issuer, Audience: "trust-authority", JWKSURL: jwks.URL,
			AllowedAgents: []string{"mandate-agent", "mandate-operator"}}),
		Issuers: []string{orch}, Operators: []string{operator},
		Roots: []*x509.Certificate{h.pki.Root}, Intermediates: []*x509.Certificate{h.pki.Inter}, BundlePEM: h.pki.BundlePEM(), JWKS: h.jwk.JWKS(),
		Peer: func(r *http.Request) (string, crypto.PublicKey, error) {
			id := r.Header.Get("X-Test-Peer")
			if id == "" {
				return "", nil, errors.New("no peer")
			}
			return id, &h.keys[id].PublicKey, nil
		},
	}
	h.srv = httptest.NewServer(h.api.Internal())
	t.Cleanup(h.srv.Close)
	return h
}

func (h *harness) token(sub, client string, scopes ...string) string {
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: h.tokKey}, (&jose.SignerOptions{}).WithHeader("kid", "kc1").WithType("JWT"))
	tok, err := jwt.Signed(signer).Claims(map[string]any{"iss": issuer, "aud": "trust-authority", "sub": sub, "azp": client,
		"scope": strings.Join(scopes, " "), "exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix()}).Serialize()
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

type resp struct {
	status int
	body   map[string]any
	raw    []byte
	hdr    http.Header
}

func (h *harness) call(method, path, peer, token, idem string, body any) resp {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, rd)
	if peer != "" {
		req.Header.Set("X-Test-Peer", peer)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := resp{status: res.StatusCode, raw: raw, hdr: res.Header}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (r resp) problem() string {
	t, _ := r.body["type"].(string)
	return strings.TrimPrefix(t, "https://errors.mandate.internal/")
}

func runBody(runID string) map[string]any {
	return map[string]any{"kind": "run", "run_id": runID, "scopes": allScopes, "currency": "INR", "max_amount_minor": 10_000_000}
}

func (h *harness) issueRun(t *testing.T, sub, runID string) resp {
	r := h.call("POST", "/v1/agents", orch, h.token(sub, "mandate-agent", ScopeIssue), "run:"+runID+":"+sub, runBody(runID))
	if r.status != http.StatusCreated {
		t.Fatalf("issue run: %d %s", r.status, r.raw)
	}
	return r
}

func (h *harness) payBody(parent resp, amount int64) map[string]any {
	return map[string]any{"kind": "payment", "parent": parent.body["certificate"], "scopes": []string{"payments:initiate"},
		"payee_id": "pye_bescom", "currency": "INR", "max_amount_minor": amount}
}

func (h *harness) verify(header, peer, sub string, req delegation.Request) delegation.Result {
	return delegation.Verify(delegation.Input{Header: header, Roots: h.api.Roots, Intermediate: h.api.Intermediates, Now: time.Now(),
		Revocation: delegation.Revocation{IssuedAt: time.Now()}, PeerID: peer, TokenSub: sub, Request: req})
}

func TestIssueRunAndPaymentEndToEnd(t *testing.T) {
	h := newHarness(t)
	run := h.issueRun(t, "u1", "run_1")
	if got := h.verify(run.body["header"].(string), orch, "u1", delegation.Request{Scope: "mail:read"}); !got.OK {
		t.Fatalf("run header rejected: %s", got.Reason)
	}
	if got := h.verify(run.body["header"].(string), gateway, "u1", delegation.Request{Scope: "mail:read"}); got.Reason != delegation.PeerMismatch {
		t.Fatalf("run header presented by the gateway: %s", got.Reason)
	}
	pay := h.call("POST", "/v1/agents", orch, h.token("u1", "mandate-agent", ScopeIssue), "run_1:payment:1", h.payBody(run, 245000))
	if pay.status != http.StatusCreated {
		t.Fatalf("issue payment: %d %s", pay.status, pay.raw)
	}
	req := delegation.Request{Scope: "payments:initiate", Payment: &delegation.Payment{PayeeID: "pye_bescom", Currency: "INR", AmountMinor: 245000}}
	got := h.verify(pay.body["header"].(string), orch, "u1", req)
	if !got.OK || got.Leaf.ParentSerial != run.body["serial"] || got.Leaf.RunID != "run_1" {
		t.Fatalf("payment header: %s %+v", got.Reason, got.Leaf)
	}
	writeSamples(t, h, run, pay)
}

func TestIdempotency(t *testing.T) {
	h := newHarness(t)
	tok := h.token("u1", "mandate-agent", ScopeIssue)
	a := h.call("POST", "/v1/agents", orch, tok, "run:idem-1", runBody("run_i"))
	b := h.call("POST", "/v1/agents", orch, tok, "run:idem-1", runBody("run_i"))
	if a.status != 201 || b.status != 200 || !bytes.Equal(a.raw, b.raw) || b.hdr.Get("Idempotent-Replay") != "true" {
		t.Fatalf("replay: %d %d same=%v", a.status, b.status, bytes.Equal(a.raw, b.raw))
	}
	c := h.call("POST", "/v1/agents", orch, tok, "run:idem-1", runBody("run_other"))
	if c.status != 422 || c.problem() != "idempotency_key_reused" {
		t.Fatalf("same key, different body: %d %s", c.status, c.raw)
	}
	if d := h.call("POST", "/v1/agents", orch, tok, "", runBody("run_x")); d.status != 400 || d.problem() != "idempotency_key_required" {
		t.Fatalf("missing key: %d", d.status)
	}
	if n, _ := h.st.Certs(context.Background(), store.ByRunID, "run_i", time.Now()); len(n) != 1 {
		t.Fatalf("a replay issued another certificate: %d", len(n))
	}
}

func TestIssueRefusals(t *testing.T) {
	h := newHarness(t)
	run := h.issueRun(t, "u1", "run_r")
	issueTok := h.token("u1", "mandate-agent", ScopeIssue)
	otherRun := h.issueRun(t, "u2", "run_u2")
	cases := []struct {
		name, peer, token, want string
		status                  int
		body                    any
	}{
		{"gateway may not issue", gateway, issueTok, "peer_not_permitted", 403, runBody("run_g")},
		{"no peer", "", issueTok, "peer_unknown", 403, runBody("run_n")},
		{"wrong scope", orch, h.token("u1", "mandate-agent", ScopeRevoke), "insufficient_scope", 403, runBody("run_s")},
		{"no token", orch, "", "unauthenticated", 401, runBody("run_t")},
		{"unknown field", orch, issueTok, policy.InvalidRequest, 400, map[string]any{"kind": "run", "run_id": "run_u", "scopes": allScopes, "workload": gateway}},
		{"ceiling above parent", orch, issueTok, policy.CeilingExceedsParent, 422, h.payBody(run, 10_000_001)},
		{"ceiling above cap", orch, issueTok, policy.CeilingExceedsCap, 422, map[string]any{"kind": "run", "run_id": "run_c", "scopes": allScopes, "currency": "INR", "max_amount_minor": 50_000_001}},
		{"ttl above cap", orch, issueTok, policy.TTLExceedsCap, 422, map[string]any{"kind": "run", "run_id": "run_l", "scopes": allScopes, "currency": "INR", "max_amount_minor": 1, "ttl_seconds": 7200}},
		{"currency not allowed", orch, issueTok, policy.CurrencyNotAllowed, 422, map[string]any{"kind": "run", "run_id": "run_e", "scopes": allScopes, "currency": "EUR", "max_amount_minor": 1}},
		{"parent of another user", orch, issueTok, policy.ParentInvalid, 422, h.payBody(otherRun, 1000)},
		{"garbage parent", orch, issueTok, policy.ParentInvalid, 422, map[string]any{"kind": "payment", "parent": "AAAA", "scopes": []string{"payments:initiate"}, "payee_id": "p", "currency": "INR", "max_amount_minor": 1}},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := h.call("POST", "/v1/agents", tc.peer, tc.token, fmt.Sprintf("refusal-%03d", i), tc.body)
			if r.status != tc.status || (tc.want != "unauthenticated" && r.problem() != tc.want) {
				t.Fatalf("want %d %s, got %d %s", tc.status, tc.want, r.status, r.raw)
			}
		})
	}
	// scope_widening: a run certificate without payments:initiate cannot parent a payment certificate.
	narrow := h.call("POST", "/v1/agents", orch, issueTok, "run:narrow", map[string]any{"kind": "run", "run_id": "run_w", "scopes": []string{"notify:send"}})
	if narrow.status != 201 {
		t.Fatalf("narrow run: %d %s", narrow.status, narrow.raw)
	}
	if r := h.call("POST", "/v1/agents", orch, issueTok, "pay:wide", h.payBody(narrow, 1000)); r.status != 422 || r.problem() != policy.ScopeWidening {
		t.Fatalf("scope widening: %d %s", r.status, r.raw)
	}
	log, _ := h.st.Audit(context.Background())
	denies := 0
	for _, e := range log {
		if e.Outcome == audit.OutcomeDeny {
			denies++
		}
	}
	if _, err := audit.Verify(log); err != nil || denies < 8 {
		t.Fatalf("every refusal must be audited: %d denies, %v", denies, err)
	}
}

func TestRenew(t *testing.T) {
	h := newHarness(t)
	run := h.issueRun(t, "u1", "run_n")
	serial := run.body["serial"].(string)
	tok := h.token("u1", "mandate-agent", ScopeIssue)
	r := h.call("POST", "/v1/agents/"+serial+":renew", orch, tok, "renew:run_n:1", nil)
	if r.status != 201 || r.body["serial"] == serial {
		t.Fatalf("renew: %d %s", r.status, r.raw)
	}
	got := h.verify(r.body["header"].(string), orch, "u1", delegation.Request{Scope: "mail:read"})
	if !got.OK || got.Leaf.RunID != "run_n" {
		t.Fatalf("renewed cert: %s", got.Reason)
	}
	if x := h.call("POST", "/v1/agents/"+serial+":renew", orch, h.token("u2", "mandate-agent", ScopeIssue), "renew:other-sub", nil); x.status != 403 || x.problem() != policy.RenewNotPermitted {
		t.Fatalf("renew for another user: %d %s", x.status, x.raw)
	}
	pay := h.call("POST", "/v1/agents", orch, tok, "pay:renewtest", h.payBody(run, 100))
	if x := h.call("POST", "/v1/agents/"+pay.body["serial"].(string)+":renew", orch, tok, "renew:payment", nil); x.status != 403 || x.problem() != policy.RenewNotPermitted {
		t.Fatalf("renew of a payment certificate: %d %s", x.status, x.raw)
	}
	if x := h.call("POST", "/v1/agents/"+serial+":frobnicate", orch, tok, "renew:bad-op", nil); x.status != 404 {
		t.Fatalf("unknown operation: %d", x.status)
	}
}

func TestRevocationAuthorityAndKillSwitch(t *testing.T) {
	h := newHarness(t)
	run := h.issueRun(t, "u1", "run_k")
	issueTok := h.token("u1", "mandate-agent", ScopeIssue)
	pay := h.call("POST", "/v1/agents", orch, issueTok, "pay:run_k", h.payBody(run, 1000))
	revTok := h.token("u1", "mandate-agent", ScopeRevoke)

	if r := h.call("POST", "/v1/revocations", orch, revTok, "rev:by-sub", map[string]any{"by": "sub", "value": "u1", "reason": "x"}); r.status != 403 || r.problem() != policy.RevokeNotPermitted {
		t.Fatalf("orchestrator revoking by sub: %d %s", r.status, r.raw)
	}
	anyTok := h.token("op", "mandate-operator", ScopeRevokeAny)
	if r := h.call("POST", "/v1/revocations", orch, anyTok, "rev:any-from-orch", map[string]any{"by": "sub", "value": "u1", "reason": "x"}); r.status != 403 || r.problem() != policy.RevokeNotPermitted {
		t.Fatalf("revoke_any from a non-operator peer: %d %s", r.status, r.raw)
	}
	if r := h.call("POST", "/v1/revocations", orch, h.token("u1", "mandate-agent", ScopeIssue), "rev:noscope", map[string]any{"by": "run_id", "value": "run_k"}); r.status != 403 || r.problem() != "insufficient_scope" {
		t.Fatalf("revoke without a revoke scope: %d", r.status)
	}
	r := h.call("POST", "/v1/revocations", orch, revTok, "rev:run_k", map[string]any{"by": "run_id", "value": "run_k", "reason": "terminal"})
	if r.status != 200 || len(r.body["serials"].([]any)) != 2 {
		t.Fatalf("own run revocation: %d %s", r.status, r.raw)
	}
	list := h.call("GET", "/v1/revocations", orch, "", "", nil)
	if list.status != 200 || list.hdr.Get("Content-Type") != "application/jwt" || !strings.Contains(decodeJWS(t, h, string(list.raw)), pay.body["serial"].(string)) {
		t.Fatalf("list after revocation: %d %s", list.status, list.raw)
	}
	if again := h.callWith("GET", "/v1/revocations", orch, map[string]string{"If-None-Match": list.hdr.Get("ETag")}); again.status != 304 {
		t.Fatalf("etag: %d", again.status)
	}
	if x := h.call("POST", "/v1/agents", orch, issueTok, "pay:after-revoke", h.payBody(run, 1000)); x.status != 422 || x.problem() != policy.ParentInvalid {
		t.Fatalf("payment under a revoked run: %d %s", x.status, x.raw)
	}
	if x := h.call("POST", "/v1/agents/"+run.body["serial"].(string)+":renew", orch, issueTok, "renew:revoked", nil); x.status != 403 || x.problem() != policy.RenewNotPermitted {
		t.Fatalf("renew after revoke: %d %s", x.status, x.raw)
	}
	// Kill switch: an operator revokes a user with a block; new certificates are refused.
	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	k := h.call("POST", "/v1/revocations", operator, anyTok, "rev:kill-u1", map[string]any{"by": "sub", "value": "u1", "reason": "fraud", "block_until": until})
	if k.status != 200 {
		t.Fatalf("operator kill switch: %d %s", k.status, k.raw)
	}
	if x := h.call("POST", "/v1/agents", orch, issueTok, "run:after-kill", runBody("run_after")); x.status != 403 || x.problem() != policy.PrincipalBlocked {
		t.Fatalf("issue after kill switch: %d %s", x.status, x.raw)
	}
	h.issueRun(t, "u3", "run_u3") // other users are unaffected
}

// TestKillSwitchBlocksFutureIssuanceByDefault: revoking a user without block_until still refuses
// new certificates for that user (OVERRIDES 9a); other users are unaffected.
func TestKillSwitchBlocksFutureIssuanceByDefault(t *testing.T) {
	h := newHarness(t)
	h.issueRun(t, "u9", "run_before")
	anyTok := h.token("op", "mandate-operator", ScopeRevokeAny)
	r := h.call("POST", "/v1/revocations", operator, anyTok, "rev:kill-u9-default", map[string]any{"by": "sub", "value": "u9", "reason": "fraud"})
	if r.status != 200 || len(r.body["serials"].([]any)) != 1 {
		t.Fatalf("kill switch: %d %s", r.status, r.raw)
	}
	x := h.call("POST", "/v1/agents", orch, h.token("u9", "mandate-agent", ScopeIssue), "run:after-default-kill", runBody("run_after_kill"))
	if x.status != 403 || x.problem() != policy.PrincipalBlocked {
		t.Fatalf("issue after a kill switch without block_until: %d %s", x.status, x.raw)
	}
	h.issueRun(t, "u10", "run_other_user")
	wl := h.call("POST", "/v1/revocations", operator, anyTok, "rev:kill-gateway-wl", map[string]any{"by": "workload", "value": gateway, "reason": "x"})
	if wl.status != 200 {
		t.Fatalf("workload kill switch: %d %s", wl.status, wl.raw)
	}
}

// TestHeaderSize measures the Mandate-Delegation header (contracts section 5 limit 8192 bytes).
func TestHeaderSize(t *testing.T) {
	h := newHarness(t)
	run := h.issueRun(t, "u1", "run_RXhhbXBsZVJ1bklkMDAwMDAx")
	pay := h.call("POST", "/v1/agents", orch, h.token("u1", "mandate-agent", ScopeIssue), "pay:size", h.payBody(run, 245000))
	rh, ph := len(run.body["header"].(string)), len(pay.body["header"].(string))
	t.Logf("Mandate-Delegation size: run %d bytes, payment %d bytes (limit %d)", rh, ph, delegation.MaxHeaderBytes)
	if ph >= delegation.MaxHeaderBytes/2 || rh >= ph {
		t.Fatalf("header sizes run=%d payment=%d", rh, ph)
	}
}

func TestReadEndpoints(t *testing.T) {
	h := newHarness(t)
	h.issueRun(t, "u1", "run_read")
	cp := h.call("GET", "/v1/audit/checkpoint", gateway, "", "", nil)
	if cp.status != 200 || !strings.Contains(decodeJWS(t, h, string(cp.raw)), `"count":1`) {
		t.Fatalf("checkpoint: %d %s", cp.status, cp.raw)
	}
	if b := h.call("GET", "/.well-known/trust-bundle.pem", gateway, "", "", nil); b.status != 200 || !bytes.Equal(b.raw, h.pki.BundlePEM()) {
		t.Fatal("trust bundle")
	}
	if j := h.call("GET", "/.well-known/jwks.json", gateway, "", "", nil); j.status != 200 || !strings.Contains(string(j.raw), h.jwk.KID) {
		t.Fatal("jwks")
	}
	if x := h.call("GET", "/v1/revocations", "", "", "", nil); x.status != 403 {
		t.Fatalf("list without a peer: %d", x.status)
	}
}

func (h *harness) callWith(method, path, peer string, hdrs map[string]string) resp {
	req, _ := http.NewRequest(method, h.srv.URL+path, nil)
	req.Header.Set("X-Test-Peer", peer)
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	return resp{status: res.StatusCode, hdr: res.Header}
}

func decodeJWS(t *testing.T, h *harness, s string) string {
	obj, err := jose.ParseSignedCompact(s, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := obj.Verify(&h.jwk.Key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

// writeSamples writes Go-issued certificates and a signed revocation list for the C# interop tests
// and the contract validator (contracts/testdata/generated is not committed).
func writeSamples(t *testing.T, h *harness, run, pay resp) {
	dir := filepath.Join("..", "..", "..", "..", "contracts", "testdata", "generated")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	revTok := h.token("u1", "mandate-agent", ScopeRevoke)
	other := h.issueRun(t, "u1", "run_sample_revoked")
	if r := h.call("POST", "/v1/revocations", orch, revTok, "rev:sample", map[string]any{"by": "serial", "value": other.body["serial"], "reason": "sample"}); r.status != 200 {
		t.Fatalf("sample revocation: %d", r.status)
	}
	listJWS, _, _ := h.api.Revoker.List(ctx)
	out, _ := h.st.ClaimOutbox(ctx, 10, time.Minute, time.Now())
	if len(out) != 1 {
		t.Fatalf("expected one revoked event, got %d", len(out))
	}
	sample := map[string]any{
		"note":             "Go-issued samples from services/trust-go/internal/httpapi tests; regenerated on every run",
		"generated_at":     time.Now().UTC().Format(time.RFC3339),
		"trust_bundle_pem": string(h.pki.BundlePEM()),
		"peer_spiffe_id":   orch, "token_sub": "u1",
		"run_header": run.body["header"], "payment_header": pay.body["header"],
		"payment_request":   map[string]any{"scope": "payments:initiate", "payee_id": "pye_bescom", "currency": "INR", "amount_minor": 245000},
		"revocation_list":   listJWS,
		"revoked_serial":    other.body["serial"],
		"revoked_header":    other.body["header"],
		"revocation_jwks":   h.jwk.JWKS(),
		"run_serial":        run.body["serial"],
		"payment_not_after": pay.body["not_after"],
	}
	b, _ := json.MarshalIndent(sample, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "trust-certificates.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trust-trust_revoked.json"), out[0].Payload, 0o644); err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(h.jwk.JWKS())
	_ = os.WriteFile(filepath.Join(dir, "trust-jwks.json"), jwks, 0o644)
}
