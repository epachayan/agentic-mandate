package ca

import (
	"math/rand"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/delegation"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/testpki"
)

// TestChildAcceptedExactlyWhenNarrowerOrEqual (CX-2 property): for random run parents and payment
// children, the issuer's policy and the verifier's R8 agree with an independent oracle: a child is
// allowed exactly when it is narrower or equal (scope, expiry, ceiling, currency), and otherwise both
// name the same first refusal. Children are minted straight from the CA, so the verifier also sees
// the wider ones the policy would never issue.
func TestChildAcceptedExactlyWhenNarrowerOrEqual(t *testing.T) {
	p := testpki.New(t)
	a, err := New(p.Inter, p.InterKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := policy.Default()
	cfg.WorkloadScopes = map[string][]string{workload: {"mail:read", "payments:initiate"}}
	cfg.Currencies = []string{"INR", "USD"}
	cfg.AmountCaps = map[string]int64{"INR": 10_000_000, "USD": 10_000_000}
	cfg.PaymentTTLMax = 30 * time.Minute
	rng := rand.New(rand.NewSource(20261120))
	now := time.Now().Truncate(time.Second)
	currencies := []string{"INR", "USD"}
	counts := map[string]int{}
	for i := 0; i < 300; i++ {
		hasPay := rng.Intn(4) != 0
		pc := delegation.Claims{V: 1, Kind: "run", Sub: "user-1", Workload: workload, RunID: "run_prop", Scopes: []string{"mail:read"}}
		if hasPay {
			pc.Scopes = []string{"mail:read", "payments:initiate"}
			pc.Currency = currencies[rng.Intn(2)]
			pc.MaxAmountMinor = 1 + rng.Int63n(2_000_000)
		}
		parentNA := now.Add(time.Duration(60+rng.Intn(1740)) * time.Second)
		run, err := a.Issue(Spec{Claims: pc, SAN: workload + "/run/run_prop", PublicKey: &p.SVIDKey.PublicKey,
			NotBefore: now.Add(-30 * time.Second), NotAfter: parentNA})
		if err != nil {
			t.Fatal(err)
		}
		pc.JTI = run.Serial
		cc := currencies[rng.Intn(2)]
		ceiling := 1 + rng.Int63n(2_000_000)
		ttl := time.Duration(30+rng.Intn(1771)) * time.Second // within the 30 min cap set above
		childNA := now.Add(ttl)

		// oracle, in the R8 order
		want := ""
		switch {
		case !hasPay:
			want = delegation.ScopeWidening
		case childNA.After(parentNA):
			want = delegation.TTLExceedsParent
		case ceiling > pc.MaxAmountMinor:
			want = delegation.CeilingExceedsParent
		case cc != pc.Currency:
			want = delegation.CurrencyMismatchParent
		}
		counts[want]++

		_, ref := cfg.Payment(workload, "user-1", pc, run.Serial, parentNA, policy.PaymentRequest{Scopes: []string{"payments:initiate"},
			PayeeID: "pye_1", Currency: cc, MaxAmountMinor: ceiling, TTL: ttl}, now)
		gotPolicy := ""
		if ref != nil {
			gotPolicy = ref.Type
		}
		if gotPolicy != want {
			t.Fatalf("case %d: policy %q, oracle %q", i, gotPolicy, want)
		}

		child, err := a.Issue(Spec{Claims: delegation.Claims{V: 1, Kind: "payment", Sub: "user-1", Workload: workload, RunID: "run_prop",
			Scopes: []string{"payments:initiate"}, Currency: cc, MaxAmountMinor: ceiling, PayeeID: "pye_1", ParentSerial: run.Serial},
			SAN: workload + "/run/run_prop/pay/1", PublicKey: &p.SVIDKey.PublicKey, NotBefore: now.Add(-30 * time.Second), NotAfter: childNA})
		if err != nil {
			t.Fatal(err)
		}
		req := delegation.Request{Scope: "payments:initiate", Payment: &delegation.Payment{PayeeID: "pye_1", Currency: cc, AmountMinor: 1}}
		got := verify(t, p, req, child.DER, run.DER)
		gotVerifier := got.Reason
		if got.OK {
			gotVerifier = ""
		}
		if gotVerifier != want {
			t.Fatalf("case %d: verifier %q (%s), oracle %q", i, got.Reason, got.Rule, want)
		}
	}
	for _, k := range []string{"", delegation.ScopeWidening, delegation.TTLExceedsParent, delegation.CeilingExceedsParent, delegation.CurrencyMismatchParent} {
		if counts[k] == 0 {
			t.Fatalf("no case for %q: the generator does not cover it (%v)", k, counts)
		}
	}
	t.Logf("outcomes: %v", counts)
}
