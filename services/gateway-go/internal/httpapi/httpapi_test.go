package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/epachayan/agentic-mandate/gateway/internal/approval"
	"github.com/epachayan/agentic-mandate/gateway/internal/canon"
	"github.com/epachayan/agentic-mandate/gateway/internal/events"
	"github.com/epachayan/agentic-mandate/gateway/internal/keys"
	"github.com/epachayan/agentic-mandate/gateway/internal/store"
	"github.com/epachayan/agentic-mandate/gateway/internal/whatsapp"
	"github.com/epachayan/agentic-mandate/libs/go/auth"
)

type harness struct {
	t        *testing.T
	api      *Server
	st       *store.Memory
	public   *httptest.Server
	internal *httptest.Server
	idpKey   *rsa.PrivateKey
	sent     *[]map[string]any
	mails    *[]string
	secret   []byte
}

type recMailer struct {
	mu  sync.Mutex
	out *[]string
}

func (m *recMailer) Send(_ context.Context, to, subject, body, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	*m.out = append(*m.out, to+"|"+subject+"|"+key)
	return nil
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	idpKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &idpKey.PublicKey, KeyID: "idp", Algorithm: "RS256", Use: "sig"}}})
	}))
	t.Cleanup(jwks.Close)
	var sent []map[string]any
	var mu sync.Mutex
	graph := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var b map[string]any
		_ = json.Unmarshal(raw, &b)
		mu.Lock()
		sent = append(sent, b)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"messages":[{"id":"wamid.OUT"}]}`))
	}))
	t.Cleanup(graph.Close)

	st := store.NewMemory()
	sk, _ := keys.GenerateSigningKey()
	sender := whatsapp.Sender{API: whatsapp.NewClient(graph.URL, "v21.0", "PNID", "tok", 1000), Windows: st, Now: time.Now,
		Templates: whatsapp.Templates{Language: "en", Notification: "n", Approval: "a", LinkAccount: "l"}}
	var mails []string
	h := &harness{t: t, st: st, idpKey: idpKey, sent: &sent, mails: &mails, secret: []byte("app-secret")}
	h.api = &Server{
		Store: st, WhatsApp: sender, Mailer: &recMailer{out: &mails},
		Validator: auth.NewValidator(auth.Config{Issuer: "https://idp/realms/mandate", Audience: "gateway", JWKSURL: jwks.URL, AllowedAgents: []string{"mandate-agent"}}),
		Approvals: &approval.Service{Store: st, WhatsApp: sender, Key: sk, Issuer: "https://gateway.mandate.internal", Audience: "bank-agent",
			AssertionTTL: 15 * time.Minute, DefaultTTL: 15 * time.Minute, MaxTTL: time.Hour, Now: time.Now},
		AppSecret: h.secret, VerifyToken: "verify-me", PhoneNumberID: "PNID", LinkBaseURL: "https://mandate.example/link/",
		JWKS: keys.JWKS(sk), Now: time.Now,
	}
	h.public = httptest.NewServer(h.api.Public())
	h.internal = httptest.NewServer(h.api.Internal())
	t.Cleanup(h.public.Close)
	t.Cleanup(h.internal.Close)
	return h
}

func (h *harness) token(scope string, extra map[string]any) string {
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: h.idpKey}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "idp"))
	c := map[string]any{"iss": "https://idp/realms/mandate", "aud": "gateway", "sub": "u1", "azp": "mandate-agent", "scope": scope,
		"exp": time.Now().Add(5 * time.Minute).Unix(), "phone_number": "+919800000001", "phone_number_verified": true,
		"email": "nitin@example.com", "email_verified": true}
	for k, v := range extra {
		c[k] = v
	}
	s, _ := jwt.Signed(signer).Claims(c).Serialize()
	return s
}

func (h *harness) webhook(body string) int {
	m := hmac.New(sha256.New, h.secret)
	m.Write([]byte(body))
	req, _ := http.NewRequest("POST", h.public.URL+"/webhooks/whatsapp", strings.NewReader(body))
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(m.Sum(nil)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (h *harness) call(method, path, token string, headers map[string]string, body any) (int, map[string]any) {
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, h.internal.URL+path, bytes.NewReader(raw))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func textWebhook(id, from, text string) string {
	return fmt.Sprintf(`{"object":"whatsapp_business_account","entry":[{"id":"W","changes":[{"field":"messages","value":{"metadata":{"phone_number_id":"PNID"},
	"messages":[{"from":%q,"id":%q,"timestamp":"%d","type":"text","text":{"body":%q}}]}}]}]}`, from, id, time.Now().Unix(), text)
}

func buttonWebhook(id, from, button string) string {
	return fmt.Sprintf(`{"object":"whatsapp_business_account","entry":[{"id":"W","changes":[{"field":"messages","value":{"metadata":{"phone_number_id":"PNID"},
	"messages":[{"from":%q,"id":%q,"timestamp":"%d","type":"interactive","interactive":{"type":"button_reply","button_reply":{"id":%q,"title":"Approve"}}}]}}]}]}`,
		from, id, time.Now().Unix(), button)
}

// writeSample records an emitted event for the cross-language schema check
// (contracts/tools/validate_samples.py).
func writeSample(t *testing.T, name string, payload []byte) {
	dir := filepath.Join("..", "..", "..", "..", "contracts", "testdata", "generated")
	_ = os.MkdirAll(dir, 0o755)
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, payload, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "gateway-"+name+".json"), pretty.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookVerification(t *testing.T) {
	h := newHarness(t)
	resp, _ := http.Get(h.public.URL + "/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=verify-me&hub.challenge=12345")
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "12345" {
		t.Fatalf("verify: %d %s", resp.StatusCode, b)
	}
	resp, _ = http.Get(h.public.URL + "/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=wrong&hub.challenge=1")
	_ = resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("wrong token: %d", resp.StatusCode)
	}
}

func TestUnsignedWebhookRejected(t *testing.T) {
	h := newHarness(t)
	resp, _ := http.Post(h.public.URL+"/webhooks/whatsapp", "application/json", strings.NewReader(textWebhook("wamid.1", "919800000001", "hi")))
	_ = resp.Body.Close()
	if resp.StatusCode != 401 || len(h.st.Outbox()) != 0 {
		t.Fatalf("unsigned: %d, events %d", resp.StatusCode, len(h.st.Outbox()))
	}
}

func TestInboundTextBecomesOneEvent(t *testing.T) {
	h := newHarness(t)
	body := textWebhook("wamid.T1", "919800000001", "pay my BESCOM bill")
	first, redelivered := h.webhook(body), h.webhook(body) // Meta redelivers the same message
	if first != 200 || redelivered != 200 {
		t.Fatal("webhook not accepted")
	}
	out := h.st.Outbox()
	if len(out) != 1 || out[0].Subject != events.SubjectInbound {
		t.Fatalf("events: %d", len(out))
	}
	var env events.Envelope
	_ = json.Unmarshal(out[0].Payload, &env)
	var d events.MessageReceived
	_ = json.Unmarshal(env.Data, &d)
	if env.Type != events.TypeMessageReceived || d.Text != "pay my BESCOM bill" || d.WaID != "919800000001" || env.TraceParent == "" {
		t.Fatalf("event %+v %+v", env, d)
	}
	writeSample(t, "message_received", out[0].Payload)
}

func TestApprovalFlowThroughAPI(t *testing.T) {
	h := newHarness(t)
	h.webhook(textWebhook("wamid.T1", "919800000001", "pay")) // opens the 24 h window
	intent := canon.Intent{Amount: "2500.00", Currency: "INR", MandateID: "vrp-1", PayeeID: "payee-bescom", Reference: "BESCOM Oct", Subject: "u1"}
	body := map[string]any{"correlation_id": "run-42", "intent": intent, "display": map[string]string{"payee_name": "BESCOM", "masked_account": "XXXX1234"}}
	tok := h.token("approvals:request", nil)

	code, _ := h.call("POST", "/v1/approvals", h.token("mail:read", nil), map[string]string{"Idempotency-Key": "run-42:approval"}, body)
	if code != 403 {
		t.Fatalf("wrong scope: %d", code)
	}
	code, _ = h.call("POST", "/v1/approvals", tok, nil, body)
	if code != 400 {
		t.Fatalf("missing idempotency key: %d", code)
	}
	code, res := h.call("POST", "/v1/approvals", tok, map[string]string{"Idempotency-Key": "run-42:approval"}, body)
	if code != 201 || res["intent_hash"] != intent.Hash() {
		t.Fatalf("create: %d %v", code, res)
	}
	id := res["approval_id"].(string)
	last := (*h.sent)[len(*h.sent)-1]
	if last["type"] != "interactive" || last["to"] != "919800000001" {
		t.Fatalf("prompt: %v", last)
	}

	// A forwarded button pressed from another phone does nothing.
	h.webhook(buttonWebhook("wamid.B0", "919999999999", "apv:"+id+":approve"))
	h.webhook(buttonWebhook("wamid.B1", "919800000001", "apv:"+id+":approve"))
	var decided []events.Envelope
	for _, rec := range h.st.Outbox() {
		if rec.Subject == events.SubjectApproval {
			var env events.Envelope
			_ = json.Unmarshal(rec.Payload, &env)
			decided = append(decided, env)
			writeSample(t, "approval_decided", rec.Payload)
		}
	}
	if len(decided) != 1 || decided[0].CorrelationID != "run-42" {
		t.Fatalf("decided events: %d", len(decided))
	}

	// The JWKS the bank agent fetches verifies the assertion.
	resp, _ := http.Get(h.internal.URL + "/.well-known/jwks.json")
	var set jose.JSONWebKeySet
	_ = json.NewDecoder(resp.Body).Decode(&set)
	_ = resp.Body.Close()
	var d events.ApprovalDecided
	_ = json.Unmarshal(decided[0].Data, &d)
	tokn, _ := jwt.ParseSigned(d.Assertion, []jose.SignatureAlgorithm{jose.ES256})
	var claims map[string]any
	if err := tokn.Claims(set.Keys[0].Key, &claims); err != nil || claims["intent_hash"] != intent.Hash() {
		t.Fatalf("assertion via published JWKS: %v %v", err, claims)
	}
	_ = os.WriteFile(filepath.Join("..", "..", "..", "..", "contracts", "testdata", "generated", "gateway-jwks.json"), mustJSON(set), 0o644)

	// Mismatched subject is refused.
	body["intent"] = canon.Intent{Amount: "1.00", Currency: "INR", MandateID: "vrp-1", PayeeID: "p", Reference: "r", Subject: "someone-else"}
	code, _ = h.call("POST", "/v1/approvals", tok, map[string]string{"Idempotency-Key": "run-43:approval"}, body)
	if code != 403 {
		t.Fatalf("subject mismatch: %d", code)
	}
}

func TestNotificationsGoToTokenAddressesOnce(t *testing.T) {
	h := newHarness(t)
	tok := h.token("notify:send", nil)
	req := map[string]any{"idempotency_key": "run-42:settled", "text": "Paid ₹2,500.00 to BESCOM.", "channels": []string{"whatsapp", "email"}}
	code, res := h.call("POST", "/v1/notifications", tok, nil, req)
	if code != 200 || res["results"].(map[string]any)["email"] != "sent" {
		t.Fatalf("notify: %d %v", code, res)
	}
	code, res = h.call("POST", "/v1/notifications", tok, nil, req)
	if code != 200 || res["results"].(map[string]any)["whatsapp"] != "duplicate" {
		t.Fatalf("replay: %d %v", code, res)
	}
	if len(*h.mails) != 1 || !strings.HasPrefix((*h.mails)[0], "nitin@example.com|") {
		t.Fatalf("mails %v", *h.mails)
	}
	// Body fields can't redirect delivery.
	req["to"] = "attacker@example.com"
	if code, _ := h.call("POST", "/v1/notifications", tok, nil, req); code != 400 {
		t.Fatalf("unknown field accepted: %d", code)
	}
	unverified := h.token("notify:send", map[string]any{"email_verified": false})
	code, res = h.call("POST", "/v1/notifications", unverified, nil, map[string]any{"idempotency_key": "run-44:x", "text": "t", "channels": []string{"email"}})
	if res["results"].(map[string]any)["email"] != "unavailable" {
		t.Fatalf("unverified email: %d %v", code, res)
	}
}

func TestLinkInviteOnlyToConfiguredBase(t *testing.T) {
	h := newHarness(t)
	tok := h.token("channel:system", map[string]any{"sub": "service-account-mandate-agent"})
	if code, _ := h.call("POST", "/v1/system/link-invites", tok, nil, map[string]string{"wa_id": "919800000002", "url": "https://evil.example/phish"}); code != 422 {
		t.Fatalf("foreign url: %d", code)
	}
	if code, _ := h.call("POST", "/v1/system/link-invites", tok, nil, map[string]string{"wa_id": "919800000002", "url": "https://mandate.example/link/start?t=abc"}); code != 200 {
		t.Fatalf("invite: %d", code)
	}
	if last := (*h.sent)[len(*h.sent)-1]; last["type"] != "template" {
		t.Fatalf("outside window must use template: %v", last)
	}
}

func mustJSON(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}
