package approval

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/epachayan/agentic-mandate/gateway/internal/canon"
	"github.com/epachayan/agentic-mandate/gateway/internal/events"
	"github.com/epachayan/agentic-mandate/gateway/internal/keys"
	"github.com/epachayan/agentic-mandate/gateway/internal/model"
	"github.com/epachayan/agentic-mandate/gateway/internal/store"
	"github.com/epachayan/agentic-mandate/gateway/internal/whatsapp"
	"github.com/epachayan/agentic-mandate/libs/go/auth"
)

type fakeWA struct {
	mu      sync.Mutex
	prompts []string
	bodies  []string   // free-form prompt text, as sent inside the 24 h window
	params  [][]string // approval template parameters, as sent outside it
	notes   []string
	fail    error
}

func (f *fakeWA) Prompt(_ context.Context, to, body string, b []whatsapp.Button, templateParams []string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return "", f.fail
	}
	f.prompts = append(f.prompts, to+"|"+b[0].ID)
	f.bodies = append(f.bodies, body)
	f.params = append(f.params, templateParams)
	return "wamid.p", nil
}

func (f *fakeWA) Notify(_ context.Context, to, text string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notes = append(f.notes, to+"|"+text)
	return "wamid.n", nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func setup(t *testing.T) (*Service, *store.Memory, *fakeWA, *clock) {
	t.Helper()
	k, _ := keys.GenerateSigningKey()
	st, wa := store.NewMemory(), &fakeWA{}
	c := &clock{t: time.Date(2026, 11, 7, 10, 0, 0, 0, time.UTC)}
	return &Service{Store: st, WhatsApp: wa, Key: k, Issuer: "https://gateway.mandate.internal", Audience: "bank-agent",
		AssertionTTL: 15 * time.Minute, DefaultTTL: 15 * time.Minute, MaxTTL: time.Hour, Now: c.now}, st, wa, c
}

var user = auth.Principal{Subject: "u1", Phone: "919800000001", PhoneVerified: true, Scopes: []string{"approvals:request"}}

func req() CreateRequest {
	return CreateRequest{CorrelationID: "run-1",
		Intent:  canon.Intent{Amount: "2500.00", Currency: "INR", MandateID: "m1", PayeeID: "p1", Reference: "BESCOM Oct", Subject: "u1"},
		Display: model.Display{PayeeName: "BESCOM\n", MaskedAccount: "XXXX1234"}}
}

func decided(t *testing.T, st *store.Memory) []events.ApprovalDecided {
	t.Helper()
	var out []events.ApprovalDecided
	for _, rec := range st.Outbox() {
		var env events.Envelope
		_ = json.Unmarshal(rec.Payload, &env)
		if env.Type != events.TypeApprovalDecided {
			continue
		}
		var d events.ApprovalDecided
		_ = json.Unmarshal(env.Data, &d)
		out = append(out, d)
	}
	return out
}

func TestCreatePromptsBoundPhoneAndIsIdempotent(t *testing.T) {
	s, _, wa, _ := setup(t)
	a, err := s.Create(context.Background(), user, "k1", req())
	if err != nil {
		t.Fatal(err)
	}
	if a.WaID != user.Phone || a.IntentHash != req().Intent.Hash() || a.Display.PayeeName != "BESCOM" {
		t.Fatalf("approval %+v", a)
	}
	again, err := s.Create(context.Background(), user, "k1", req())
	if err != nil || again.ID != a.ID || len(wa.prompts) != 1 {
		t.Fatalf("replay: %v prompts=%d", err, len(wa.prompts))
	}
	r := req()
	r.Intent.Amount = "9999.00"
	if _, err := s.Create(context.Background(), user, "k1", r); !errors.Is(err, ErrIdempotencyReuse) {
		t.Fatalf("reuse: %v", err)
	}
}

func TestCreateRetryResendsAfterFailedPrompt(t *testing.T) {
	s, _, wa, _ := setup(t)
	wa.fail = errors.New("graph down")
	if _, err := s.Create(context.Background(), user, "k1", req()); err == nil {
		t.Fatal("expected delivery error")
	}
	wa.fail = nil
	if _, err := s.Create(context.Background(), user, "k1", req()); err != nil || len(wa.prompts) != 1 {
		t.Fatalf("retry: %v prompts=%d", err, len(wa.prompts))
	}
}

func TestCreateRejections(t *testing.T) {
	s, _, _, _ := setup(t)
	unverified := user
	unverified.PhoneVerified = false
	if _, err := s.Create(context.Background(), unverified, "k", req()); !errors.Is(err, ErrPhoneNotVerified) {
		t.Fatalf("unverified: %v", err)
	}
	other := user
	other.Subject = "u2"
	if _, err := s.Create(context.Background(), other, "k", req()); !errors.Is(err, ErrSubjectMismatch) {
		t.Fatalf("subject: %v", err)
	}
	r := req()
	r.TTLSeconds = 10
	if _, err := s.Create(context.Background(), user, "k", r); !errors.Is(err, ErrBadTTL) {
		t.Fatalf("ttl: %v", err)
	}
	r = req()
	r.Intent.Amount = "-1"
	if _, err := s.Create(context.Background(), user, "k", r); !errors.Is(err, canon.ErrInvalidIntent) {
		t.Fatalf("intent: %v", err)
	}
}

func TestApproveMintsVerifiableAssertion(t *testing.T) {
	s, st, _, _ := setup(t)
	a, _ := s.Create(context.Background(), user, "k1", req())
	if err := s.HandleReply(context.Background(), "wamid.r1", user.Phone, "apv:"+a.ID+":approve"); err != nil {
		t.Fatal(err)
	}
	ds := decided(t, st)
	if len(ds) != 1 || ds[0].Decision != "approved" || ds[0].Assertion == "" || ds[0].CorrelationID != "run-1" {
		t.Fatalf("events %+v", ds)
	}
	tok, err := jwt.ParseSigned(ds[0].Assertion, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if typ := tok.Headers[0].ExtraHeaders[jose.HeaderType]; typ != AssertionType {
		t.Fatalf("typ %v", typ)
	}
	var c struct {
		jwt.Claims
		IntentHash string   `json:"intent_hash"`
		Decision   string   `json:"decision"`
		AMR        []string `json:"amr"`
	}
	if err := tok.Claims(&s.Key.Private.PublicKey, &c); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(jwt.Expected{Issuer: s.Issuer, AnyAudience: jwt.Audience{"bank-agent"}, Subject: "u1", ID: a.ID, Time: s.Now()}); err != nil {
		t.Fatal(err)
	}
	if c.IntentHash != req().Intent.Hash() || c.Decision != "approved" || c.AMR[0] != "whatsapp_reply" {
		t.Fatalf("claims %+v", c)
	}
}

func TestReplyFromAnotherNumberIsIgnored(t *testing.T) {
	s, st, _, _ := setup(t)
	a, _ := s.Create(context.Background(), user, "k1", req())
	_ = s.HandleReply(context.Background(), "wamid.r1", "919999999999", "apv:"+a.ID+":approve")
	got, _ := st.GetApproval(context.Background(), a.ID)
	if got.Status != model.ApprovalPending || len(decided(t, st)) != 0 {
		t.Fatalf("foreign reply decided the approval: %s", got.Status)
	}
}

func TestRedeliveredAndSecondRepliesDoNotDecideTwice(t *testing.T) {
	s, st, wa, _ := setup(t)
	a, _ := s.Create(context.Background(), user, "k1", req())
	_ = s.HandleReply(context.Background(), "wamid.r1", user.Phone, "apv:"+a.ID+":approve")
	_ = s.HandleReply(context.Background(), "wamid.r1", user.Phone, "apv:"+a.ID+":approve") // redelivery
	_ = s.HandleReply(context.Background(), "wamid.r2", user.Phone, "apv:"+a.ID+":reject")  // changed mind
	ds := decided(t, st)
	if len(ds) != 1 || ds[0].Decision != "approved" {
		t.Fatalf("decisions %+v", ds)
	}
	if len(wa.notes) != 2 { // "Approved..." and "already approved"
		t.Fatalf("notes %v", wa.notes)
	}
}

func TestLateReplyExpires(t *testing.T) {
	s, st, _, c := setup(t)
	a, _ := s.Create(context.Background(), user, "k1", req())
	c.t = c.t.Add(16 * time.Minute)
	_ = s.HandleReply(context.Background(), "wamid.r1", user.Phone, "apv:"+a.ID+":approve")
	ds := decided(t, st)
	if len(ds) != 1 || ds[0].Decision != "expired" || ds[0].Assertion != "" {
		t.Fatalf("decisions %+v", ds)
	}
}

func TestSweeperExpiresAndRaceWithReplyHasOneWinner(t *testing.T) {
	s, st, _, c := setup(t)
	a, _ := s.Create(context.Background(), user, "k1", req())
	c.t = c.t.Add(15 * time.Minute)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = s.ExpireDue(context.Background(), 10) }()
	go func() {
		defer wg.Done()
		_ = s.HandleReply(context.Background(), "wamid.r", user.Phone, "apv:"+a.ID+":approve")
	}()
	wg.Wait()
	if ds := decided(t, st); len(ds) != 1 || ds[0].Decision != "expired" {
		t.Fatalf("decisions %+v", ds)
	}
}

func TestFormatAmount(t *testing.T) {
	for in, want := range map[string]string{"5.00": "₹5.00", "1450.00": "₹1,450.00", "123456.78": "₹1,23,456.78", "12345678.00": "₹1,23,45,678.00"} {
		if got := FormatAmount(in, "INR"); got != want {
			t.Fatalf("%s: %s want %s", in, got, want)
		}
	}
	if got := FormatAmount("1234567.50", "USD"); got != "USD 1,234,567.50" {
		t.Fatal(got)
	}
}
