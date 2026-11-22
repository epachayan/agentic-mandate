package whatsapp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/gateway/internal/model"
)

func sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func TestVerifySignature(t *testing.T) {
	secret, body := []byte("app-secret"), []byte(`{"object":"whatsapp_business_account"}`)
	if !VerifySignature(secret, body, sign(secret, body)) {
		t.Fatal("valid signature rejected")
	}
	for name, h := range map[string]string{
		"wrong secret": sign([]byte("other"), body), "no prefix": sign(secret, body)[7:],
		"sha1": "sha1=abcd", "empty": "", "truncated": sign(secret, body)[:30], "not hex": "sha256=zz",
	} {
		if VerifySignature(secret, body, h) {
			t.Fatalf("%s accepted", name)
		}
	}
	if VerifySignature(secret, append(body, ' '), sign(secret, body)) {
		t.Fatal("modified body accepted")
	}
}

const sample = `{
 "object": "whatsapp_business_account",
 "entry": [{"id": "WABA", "changes": [{"field": "messages", "value": {
   "messaging_product": "whatsapp",
   "metadata": {"display_phone_number": "15550001111", "phone_number_id": "PNID"},
   "contacts": [{"profile": {"name": "Nitin"}, "wa_id": "919800000001"}],
   "messages": [
     {"from": "919800000001", "id": "wamid.T", "timestamp": "1762500000", "type": "text", "text": {"body": "pay my electricity bill"}},
     {"from": "919800000001", "id": "wamid.B", "timestamp": "1762500060", "type": "interactive",
      "interactive": {"type": "button_reply", "button_reply": {"id": "apv:apv_x:approve", "title": "Approve"}}},
     {"from": "919800000001", "id": "wamid.Q", "timestamp": "1762500061", "type": "button", "button": {"payload": "apv:apv_y:reject", "text": "Reject"}},
     {"from": "919800000001", "id": "wamid.I", "timestamp": "1762500062", "type": "image", "image": {"id": "m"}}
   ],
   "statuses": [{"id": "wamid.OUT", "status": "delivered", "recipient_id": "919800000001", "timestamp": "1762500070"}]
 }}, {"field": "messages", "value": {"metadata": {"phone_number_id": "OTHER"},
   "messages": [{"from": "1", "id": "wamid.OTHER", "timestamp": "1", "type": "text", "text": {"body": "x"}}]}}]}]}`

func TestParse(t *testing.T) {
	msgs, statuses, err := Parse([]byte(sample), "PNID")
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 4 || len(statuses) != 1 {
		t.Fatalf("got %d messages %d statuses", len(msgs), len(statuses))
	}
	if msgs[0].Kind != KindText || msgs[0].Text != "pay my electricity bill" || !msgs[0].At.Equal(time.Unix(1762500000, 0)) {
		t.Fatalf("text: %+v", msgs[0])
	}
	if msgs[1].Kind != KindButton || msgs[1].ButtonID != "apv:apv_x:approve" {
		t.Fatalf("interactive: %+v", msgs[1])
	}
	if msgs[2].Kind != KindButton || msgs[2].ButtonID != "apv:apv_y:reject" {
		t.Fatalf("template quick reply: %+v", msgs[2])
	}
	if msgs[3].Kind != KindUnsupported {
		t.Fatalf("image: %+v", msgs[3])
	}
	if _, _, err := Parse([]byte(`{"object":"page"}`), "PNID"); !errors.Is(err, ErrNotWhatsApp) {
		t.Fatalf("other object: %v", err)
	}
}

type graph struct {
	srv      *httptest.Server
	bodies   []map[string]any
	failures atomic.Int32
	status   int
	errCode  int
}

func newGraph(t *testing.T) *graph {
	g := &graph{}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/v21.0/PNID/messages" {
			w.WriteHeader(401)
			return
		}
		if g.failures.Load() > 0 {
			g.failures.Add(-1)
			w.WriteHeader(g.status)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": g.errCode, "message": "nope"}})
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var b map[string]any
		_ = json.Unmarshal(raw, &b)
		g.bodies = append(g.bodies, b)
		_, _ = w.Write([]byte(`{"messaging_product":"whatsapp","messages":[{"id":"wamid.SENT"}]}`))
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func TestClientRetriesThrottlingButNotClientErrors(t *testing.T) {
	g := newGraph(t)
	c := NewClient(g.srv.URL, "v21.0", "PNID", "tok", 1000)
	g.status, g.errCode = 429, 130429
	g.failures.Store(2)
	id, err := c.SendText(context.Background(), "919800000001", "hello")
	if err != nil || id != "wamid.SENT" {
		t.Fatalf("after throttling: %q %v", id, err)
	}
	g.status, g.errCode = 400, 131026 // undeliverable: not retryable
	g.failures.Store(1)
	_, err = c.SendText(context.Background(), "919800000002", "hello")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != 131026 || g.failures.Load() != 0 {
		t.Fatalf("client error: %v", err)
	}
}

type windows map[string]time.Time

func (w windows) LastInbound(_ context.Context, id string) (time.Time, error) {
	t, ok := w[id]
	if !ok {
		return time.Time{}, model.ErrNotFound
	}
	return t, nil
}

func TestSenderUsesTemplateOutsideWindow(t *testing.T) {
	g := newGraph(t)
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	s := Sender{API: NewClient(g.srv.URL, "v21.0", "PNID", "tok", 1000),
		Windows:   windows{"inside": now.Add(-time.Hour), "outside": now.Add(-25 * time.Hour)},
		Templates: Templates{Language: "en", Notification: "mandate_notice", Approval: "mandate_approval", LinkAccount: "mandate_link"},
		Now:       func() time.Time { return now }}
	ctx := context.Background()
	_, _ = s.Notify(ctx, "inside", "hi")
	_, _ = s.Notify(ctx, "outside", "hi")
	_, _ = s.Notify(ctx, "never", "hi")
	btn := []Button{{ID: "apv:a:approve", Title: "Approve"}, {ID: "apv:a:reject", Title: "Reject"}}
	_, _ = s.Prompt(ctx, "inside", "Approve?", btn, []string{"₹2,500.00", "BESCOM", "ref", "15 min"})
	_, _ = s.Prompt(ctx, "outside", "Approve?", btn, []string{"₹2,500.00", "BESCOM", "ref", "15 min"})
	types := []string{}
	for _, b := range g.bodies {
		types = append(types, b["type"].(string))
	}
	want := []string{"text", "template", "template", "interactive", "template"}
	if len(types) != len(want) {
		t.Fatalf("types %v", types)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("types %v want %v", types, want)
		}
	}
	tmpl := g.bodies[4]["template"].(map[string]any)
	comps := tmpl["components"].([]any)
	if tmpl["name"] != "mandate_approval" || len(comps) != 3 {
		t.Fatalf("approval template: %+v", tmpl)
	}
	qr := comps[1].(map[string]any)["parameters"].([]any)[0].(map[string]any)
	if qr["payload"] != "apv:a:approve" {
		t.Fatalf("quick reply payload %v", qr)
	}
}
