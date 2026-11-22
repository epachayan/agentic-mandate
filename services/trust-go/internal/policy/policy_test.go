package policy

import (
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/delegation"
)

const wl = "spiffe://mandate.internal/ns/mandate/sa/orchestrator"

var allScopes = []string{"approvals:request", "mail:read", "notify:send", "payees:read", "payments:initiate"}

func cfg() Config {
	c := Default()
	c.WorkloadScopes = map[string][]string{wl: allScopes, "spiffe://mandate.internal/ns/mandate/sa/gateway": {"notify:send"}}
	c.Currencies = []string{"INR", "USD"}
	c.AmountCaps = map[string]int64{"INR": 50_000_000, "USD": 1_000_000}
	return c
}

var now = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

func goodRun() RunRequest {
	return RunRequest{RunID: "run_abc", Scopes: allScopes, Currency: "INR", MaxAmountMinor: 10_000_000}
}

func parent() (delegation.Claims, time.Time) {
	return delegation.Claims{V: 1, Kind: "run", Sub: "u1", Workload: wl, RunID: "run_abc", Scopes: allScopes,
		Currency: "INR", MaxAmountMinor: 10_000_000, JTI: "abc"}, now.Add(30 * time.Minute)
}

func goodPay() PaymentRequest {
	return PaymentRequest{Scopes: []string{"payments:initiate"}, PayeeID: "pye_1", Currency: "INR", MaxAmountMinor: 245000}
}

// TestEveryRefusal provokes each refusal name exactly once and asserts that one name.
func TestEveryRefusal(t *testing.T) {
	c := cfg()
	notifyParent := delegation.Claims{V: 1, Kind: "run", Sub: "u1", Workload: wl, RunID: "run_abc", Scopes: []string{"notify:send"}, JTI: "abc"}
	usdParent, _ := parent()
	usdParent.Currency = "USD"
	cases := []struct {
		want string
		run  func() *Refusal
	}{
		{ScopeNotAllowed, func() *Refusal {
			_, r := c.Run("spiffe://mandate.internal/ns/mandate/sa/gateway", "u1", RunRequest{RunID: "run_abc", Scopes: []string{"mail:read"}}, now)
			return r
		}},
		{CurrencyNotAllowed, func() *Refusal { r := goodRun(); r.Currency = "EUR"; _, ref := c.Run(wl, "u1", r, now); return ref }},
		{CeilingExceedsCap, func() *Refusal {
			r := goodRun()
			r.MaxAmountMinor = 50_000_001
			_, ref := c.Run(wl, "u1", r, now)
			return ref
		}},
		{TTLExceedsCap, func() *Refusal {
			r := goodRun()
			r.TTL = time.Hour + time.Second
			_, ref := c.Run(wl, "u1", r, now)
			return ref
		}},
		{ScopeWidening, func() *Refusal {
			_, r := c.Payment(wl, "u1", notifyParent, "abc", now.Add(time.Hour), goodPay(), now)
			return r
		}},
		{TTLExceedsParent, func() *Refusal {
			p, _ := parent()
			_, r := c.Payment(wl, "u1", p, "abc", now.Add(5*time.Minute), goodPay(), now)
			return r
		}},
		{CeilingExceedsParent, func() *Refusal {
			p, na := parent()
			r := goodPay()
			r.MaxAmountMinor = 10_000_001
			_, ref := c.Payment(wl, "u1", p, "abc", na, r, now)
			return ref
		}},
		{CurrencyMismatchParent, func() *Refusal {
			_, r := c.Payment(wl, "u1", usdParent, "abc", now.Add(time.Hour), goodPay(), now)
			return r
		}},
		{ParentInvalid, func() *Refusal {
			p, na := parent()
			_, r := c.Payment(wl, "u2", p, "abc", na, goodPay(), now)
			return r
		}},
		{InvalidRequest, func() *Refusal {
			r := goodRun()
			r.Scopes = []string{"mail:read", "approvals:request"}
			_, ref := c.Run(wl, "u1", r, now)
			return ref
		}},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			r := tc.run()
			if r == nil || r.Type != tc.want {
				t.Fatalf("want %s, got %v", tc.want, r)
			}
		})
	}
}

func TestEqualIsAllowed(t *testing.T) {
	c := cfg()
	p, na := parent()
	r := goodPay()
	r.MaxAmountMinor = p.MaxAmountMinor
	r.TTL = na.Sub(now) - 20*time.Minute // within the payment cap
	d, ref := c.Payment(wl, "u1", p, "abc", now.Add(r.TTL), r, now)
	if ref != nil {
		t.Fatalf("equal ceiling and expiry refused: %v", ref)
	}
	if d.Claims.ParentSerial != "abc" || d.Claims.RunID != "run_abc" || d.Claims.Kind != "payment" {
		t.Fatalf("claims %+v", d.Claims)
	}
}

// TestRequestCannotRaiseConfiguredCaps: whatever a request asks for, the decision never exceeds
// the configuration; it is refused instead.
func TestRequestCannotRaiseConfiguredCaps(t *testing.T) {
	c := cfg()
	for _, ttl := range []time.Duration{2 * time.Hour, 24 * time.Hour, 1 << 62} {
		r := goodRun()
		r.TTL = ttl
		if d, ref := c.Run(wl, "u1", r, now); ref == nil || ref.Type != TTLExceedsCap || !d.NotAfter.IsZero() {
			t.Fatalf("ttl %s: %v", ttl, ref)
		}
	}
	for _, amt := range []int64{50_000_001, 1 << 62} {
		r := goodRun()
		r.MaxAmountMinor = amt
		if _, ref := c.Run(wl, "u1", r, now); ref == nil || ref.Type != CeilingExceedsCap {
			t.Fatalf("amount %d: %v", amt, ref)
		}
	}
	d, ref := c.Run(wl, "u1", goodRun(), now)
	if ref != nil || d.NotAfter != now.Add(c.RunTTL) {
		t.Fatalf("default ttl: %v %v", ref, d.NotAfter)
	}
	// A workload not in the allow-list gets nothing, whatever it asks for.
	if _, ref := c.Run("spiffe://mandate.internal/ns/mandate/sa/unknown", "u1", RunRequest{RunID: "run_x", Scopes: []string{"notify:send"}}, now); ref == nil || ref.Type != ScopeNotAllowed {
		t.Fatalf("unknown workload: %v", ref)
	}
}

func TestMoneyFieldsOnlyWithPaymentsScope(t *testing.T) {
	c := cfg()
	if _, ref := c.Run(wl, "u1", RunRequest{RunID: "run_x", Scopes: []string{"notify:send"}, Currency: "INR", MaxAmountMinor: 1}, now); ref == nil || ref.Type != InvalidRequest {
		t.Fatalf("money without payments scope: %v", ref)
	}
	r := goodRun()
	r.Currency, r.MaxAmountMinor = "", 0
	if _, ref := c.Run(wl, "u1", r, now); ref == nil || ref.Type != InvalidRequest {
		t.Fatalf("payments scope without money: %v", ref)
	}
}
