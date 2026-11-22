package issuance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/delegation"
	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/ca"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/ratelimit"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
	"github.com/epachayan/agentic-mandate/trust/internal/testpki"
)

const orchestrator = "spiffe://mandate.internal/ns/mandate/sa/orchestrator"

var allScopes = []string{"approvals:request", "mail:read", "notify:send", "payees:read", "payments:initiate"}

// fakeStore is the memory store with failures and answers that tests can override.
type fakeStore struct {
	*store.Memory
	blocked     func() (bool, error)
	nextPayment func() (int, error)
	revoked     map[string]bool
	issueErr    error
}

func (f *fakeStore) Blocked(ctx context.Context, subject, workload string, now time.Time) (bool, error) {
	if f.blocked != nil {
		return f.blocked()
	}
	return f.Memory.Blocked(ctx, subject, workload, now)
}

func (f *fakeStore) NextPayment(ctx context.Context, workload, runID string) (int, error) {
	if f.nextPayment != nil {
		return f.nextPayment()
	}
	return f.Memory.NextPayment(ctx, workload, runID)
}

func (f *fakeStore) IsRevoked(ctx context.Context, serial string) (bool, error) {
	if f.revoked[serial] {
		return true, nil
	}
	return f.Memory.IsRevoked(ctx, serial)
}

func (f *fakeStore) Issue(ctx context.Context, c store.Certificate, record store.IdempotencyRecord, e audit.Entry) error {
	if f.issueErr != nil {
		return f.issueErr
	}
	return f.Memory.Issue(ctx, c, record, e)
}

type fixture struct {
	svc    *Service
	store  *fakeStore
	caller Caller
	clock  time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pki := testpki.New(t)
	authority, err := ca.New(pki.Inter, pki.InterKey)
	if err != nil {
		t.Fatal(err)
	}
	svid, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pol := policy.Default()
	pol.WorkloadScopes = map[string][]string{orchestrator: allScopes}
	f := &fixture{store: &fakeStore{Memory: store.NewMemory(), revoked: map[string]bool{}}, clock: time.Now(),
		caller: Caller{Workload: orchestrator, PublicKey: &svid.PublicKey, Principal: auth.Principal{Subject: "user-1", ClientID: "mandate-agent"}}}
	f.svc = &Service{Store: f.store, Authority: authority, Policy: pol, Roots: []*x509.Certificate{pki.Root},
		Intermediates: []*x509.Certificate{pki.Inter}, Limits: ratelimit.New(120), Now: func() time.Time { return f.clock }}
	return f
}

func runRequest(runID string) Request {
	return Request{Kind: delegation.KindRun, RunID: runID, Scopes: allScopes, Currency: "INR", MaxAmountMinor: 100_000}
}

func paymentRequest(parent Issued) Request {
	return Request{Kind: delegation.KindPayment, Parent: parent.Certificate, Scopes: []string{delegation.ScopePayments},
		PayeeID: "payee-electricity", Currency: "INR", MaxAmountMinor: 50_000}
}

// issue plans and issues req, failing the test on any refusal or error.
func (f *fixture) issue(t *testing.T, req Request, key string) Issued {
	t.Helper()
	plan, refusal, err := f.svc.PlanIssue(context.Background(), f.caller, req)
	if err != nil || refusal != nil {
		t.Fatalf("plan %s: %v %v", req.Kind, refusal, err)
	}
	issued, refusal, err := f.svc.Issue(context.Background(), f.caller, plan, Idempotency{Key: key, Fingerprint: "fp-" + key})
	if err != nil || refusal != nil {
		t.Fatalf("issue %s: %v %v", req.Kind, refusal, err)
	}
	return issued
}

func wantRefusal(t *testing.T, got *policy.Refusal, typ string, status int) {
	t.Helper()
	if got == nil {
		t.Fatalf("no refusal, want %s", typ)
	}
	if got.Type != typ || got.Status != status {
		t.Fatalf("refusal %s/%d (%s), want %s/%d", got.Type, got.Status, got.Detail, typ, status)
	}
}

func TestAdmitRefusesBlockedCallers(t *testing.T) {
	f := newFixture(t)
	f.store.blocked = func() (bool, error) { return true, nil }
	wantRefusal(t, f.svc.Admit(context.Background(), f.caller), policy.PrincipalBlocked, http.StatusForbidden)
}

func TestAdmitFailsClosedWhenTheBlockCheckFails(t *testing.T) {
	f := newFixture(t)
	f.store.blocked = func() (bool, error) { return false, errors.New("database down") }
	wantRefusal(t, f.svc.Admit(context.Background(), f.caller), policy.InvalidRequest, http.StatusBadRequest)
}

func TestAdmitAppliesThePerUserRateLimit(t *testing.T) {
	f := newFixture(t)
	f.svc.Limits = ratelimit.New(20, ratelimit.WithClock(func() time.Time { return f.clock })) // burst 5
	for i := 0; i < 5; i++ {
		if refusal := f.svc.Admit(context.Background(), f.caller); refusal != nil {
			t.Fatalf("request %d: %v", i+1, refusal)
		}
	}
	wantRefusal(t, f.svc.Admit(context.Background(), f.caller), policy.RateLimited, http.StatusTooManyRequests)
	other := f.caller
	other.Principal.Subject = "user-2"
	other.Workload = "spiffe://mandate.internal/ns/mandate/sa/other"
	if refusal := f.svc.Admit(context.Background(), other); refusal != nil {
		t.Fatalf("another user and workload share the limit: %v", refusal)
	}
}

func TestPlanIssueRefusesMalformedRequests(t *testing.T) {
	f := newFixture(t)
	run := f.issue(t, runRequest("run_shape"), "k-run")
	cases := map[string]struct {
		req  Request
		typ  string
		code int
	}{
		"unknown kind":         {Request{Kind: "agent"}, policy.InvalidRequest, http.StatusBadRequest},
		"run with a parent":    {func() Request { r := runRequest("run_x"); r.Parent = run.Certificate; return r }(), policy.InvalidRequest, http.StatusBadRequest},
		"run with a payee":     {func() Request { r := runRequest("run_x"); r.PayeeID = "p"; return r }(), policy.InvalidRequest, http.StatusBadRequest},
		"payment with run_id":  {func() Request { r := paymentRequest(run); r.RunID = "run_x"; return r }(), policy.InvalidRequest, http.StatusBadRequest},
		"parent not base64url": {func() Request { r := paymentRequest(run); r.Parent = "%%"; return r }(), policy.ParentInvalid, http.StatusUnprocessableEntity},
		"parent empty":         {func() Request { r := paymentRequest(run); r.Parent = ""; return r }(), policy.ParentInvalid, http.StatusUnprocessableEntity},
		"policy refusal":       {func() Request { r := runRequest("run_x"); r.Currency = "USD"; return r }(), policy.CurrencyNotAllowed, http.StatusUnprocessableEntity},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, refusal, err := f.svc.PlanIssue(context.Background(), f.caller, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			wantRefusal(t, refusal, tc.typ, tc.code)
		})
	}
}

func TestRunCertificateSANAndResponse(t *testing.T) {
	f := newFixture(t)
	issued := f.issue(t, runRequest("run_san"), "k-run")
	if issued.Kind != delegation.KindRun || issued.Serial == "" {
		t.Fatalf("issued %+v", issued)
	}
	der, _ := base64.RawURLEncoding.DecodeString(issued.Certificate)
	cert, err := delegation.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if got := cert.URIs[0].String(); got != orchestrator+"/run/run_san" {
		t.Fatalf("SAN %s", got)
	}
	var body map[string]any
	if err := json.Unmarshal(issued.Body, &body); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"serial", "kind", "not_after", "certificate", "header"} {
		if _, ok := body[field]; !ok {
			t.Fatalf("response lacks %s: %s", field, issued.Body)
		}
	}
	if len(body) != 5 {
		t.Fatalf("response has extra fields: %s", issued.Body)
	}
	stored, err := f.store.Certificate(context.Background(), issued.Serial)
	if err != nil || stored.Subject != "user-1" || stored.Workload != orchestrator || stored.RunID != "run_san" {
		t.Fatalf("stored %+v %v", stored, err)
	}
}

func TestPaymentCertificatesNumberTheirSANs(t *testing.T) {
	f := newFixture(t)
	run := f.issue(t, runRequest("run_pay"), "k-run")
	for n, key := range []string{"k-pay-1", "k-pay-2"} {
		issued := f.issue(t, paymentRequest(run), key)
		der, _ := base64.RawURLEncoding.DecodeString(issued.Certificate)
		cert, _ := delegation.ParseCertificate(der)
		want := orchestrator + "/run/run_pay/pay/" + string(rune('1'+n))
		if got := cert.URIs[0].String(); got != want {
			t.Fatalf("SAN %s, want %s", got, want)
		}
		var chain []string
		if err := json.Unmarshal([]byte(issued.Header), &chain); err != nil || len(chain) != 3 {
			t.Fatalf("payment header %v has %d certificates, want leaf, parent and intermediate", err, len(chain))
		}
	}
}

func TestPaymentCapRefusesTheThousandthCertificate(t *testing.T) {
	f := newFixture(t)
	run := f.issue(t, runRequest("run_cap"), "k-run")
	f.store.nextPayment = func() (int, error) { return MaxPaymentsPerRun + 1, nil }
	_, refusal, err := f.svc.PlanIssue(context.Background(), f.caller, paymentRequest(run))
	if err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, refusal, policy.InvalidRequest, http.StatusBadRequest)
	f.store.nextPayment = func() (int, error) { return MaxPaymentsPerRun, nil }
	if _, refusal, _ := f.svc.PlanIssue(context.Background(), f.caller, paymentRequest(run)); refusal != nil {
		t.Fatalf("payment number %d refused: %v", MaxPaymentsPerRun, refusal)
	}
}

func TestPaymentAllocationErrorIsAnError(t *testing.T) {
	f := newFixture(t)
	run := f.issue(t, runRequest("run_err"), "k-run")
	f.store.nextPayment = func() (int, error) { return 0, errors.New("database down") }
	_, refusal, err := f.svc.PlanIssue(context.Background(), f.caller, paymentRequest(run))
	if err == nil || refusal != nil {
		t.Fatalf("got refusal %v, err %v; want the store error", refusal, err)
	}
}

func TestVerifyParentRefusals(t *testing.T) {
	f := newFixture(t)
	run := f.issue(t, runRequest("run_parent"), "k-run")
	payment := f.issue(t, paymentRequest(run), "k-pay")

	t.Run("payment as parent", func(t *testing.T) {
		_, refusal, _ := f.svc.PlanIssue(context.Background(), f.caller, paymentRequest(payment))
		wantRefusal(t, refusal, policy.ParentInvalid, http.StatusUnprocessableEntity)
	})
	t.Run("another user's parent", func(t *testing.T) {
		other := f.caller
		other.Principal.Subject = "user-2"
		_, refusal, _ := f.svc.PlanIssue(context.Background(), other, paymentRequest(run))
		wantRefusal(t, refusal, policy.ParentInvalid, http.StatusUnprocessableEntity)
	})
	t.Run("revoked parent", func(t *testing.T) {
		f.store.revoked[run.Serial] = true
		defer delete(f.store.revoked, run.Serial)
		_, refusal, _ := f.svc.PlanIssue(context.Background(), f.caller, paymentRequest(run))
		wantRefusal(t, refusal, policy.ParentInvalid, http.StatusUnprocessableEntity)
	})
	t.Run("revoked intermediate", func(t *testing.T) {
		inter := delegation.SerialHex(f.svc.Authority.Intermediate.SerialNumber)
		f.store.revoked[inter] = true
		defer delete(f.store.revoked, inter)
		_, refusal, _ := f.svc.PlanIssue(context.Background(), f.caller, paymentRequest(run))
		wantRefusal(t, refusal, policy.ParentInvalid, http.StatusUnprocessableEntity)
	})
	t.Run("parent unknown to this authority", func(t *testing.T) {
		g := newFixture(t) // the same CA, but a store that never saw f's certificates
		g.svc.Authority, g.svc.Roots, g.svc.Intermediates = f.svc.Authority, f.svc.Roots, f.svc.Intermediates
		foreign := g.issue(t, runRequest("run_foreign"), "k-run")
		_, refusal, _ := f.svc.PlanIssue(context.Background(), f.caller, paymentRequest(foreign))
		wantRefusal(t, refusal, policy.ParentInvalid, http.StatusUnprocessableEntity)
	})
}

func TestPlanRenewalRefusals(t *testing.T) {
	f := newFixture(t)
	run := f.issue(t, runRequest("run_renew"), "k-run")
	payment := f.issue(t, paymentRequest(run), "k-pay")
	ctx := context.Background()

	if _, runID, refusal := f.svc.PlanRenewal(ctx, f.caller, "ffff", 0); runID != "" {
		t.Fatalf("unknown serial has run %q", runID)
	} else {
		wantRefusal(t, refusal, policy.RenewNotPermitted, http.StatusForbidden)
	}
	_, runID, refusal := f.svc.PlanRenewal(ctx, f.caller, payment.Serial, 0)
	wantRefusal(t, refusal, policy.RenewNotPermitted, http.StatusForbidden)
	if runID != "run_renew" {
		t.Fatalf("refusal audited under run %q", runID)
	}
	other := f.caller
	other.Principal.Subject = "user-2"
	_, _, refusal = f.svc.PlanRenewal(ctx, other, run.Serial, 0)
	wantRefusal(t, refusal, policy.RenewNotPermitted, http.StatusForbidden)
	if refusal.Detail != "the certificate belongs to another workload or user" {
		t.Fatalf("ownership refused by a later check: %s", refusal.Detail) // the owner check runs before verification
	}

	f.store.revoked[run.Serial] = true
	_, _, refusal = f.svc.PlanRenewal(ctx, f.caller, run.Serial, 0)
	wantRefusal(t, refusal, policy.RenewNotPermitted, http.StatusForbidden)
	delete(f.store.revoked, run.Serial)

	f.clock = f.clock.Add(2 * time.Hour) // past the run's not_after
	_, _, refusal = f.svc.PlanRenewal(ctx, f.caller, run.Serial, 0)
	wantRefusal(t, refusal, policy.RenewNotPermitted, http.StatusForbidden)
}

func TestRenewalAppliesTodaysPolicy(t *testing.T) {
	f := newFixture(t)
	run := f.issue(t, runRequest("run_today"), "k-run")
	plan, runID, refusal := f.svc.PlanRenewal(context.Background(), f.caller, run.Serial, 0)
	if refusal != nil || runID != "run_today" || plan.Action != audit.ActionRenew || plan.SAN != orchestrator+"/run/run_today" {
		t.Fatalf("renewal plan %+v %q %v", plan, runID, refusal)
	}
	f.svc.Policy.WorkloadScopes = map[string][]string{orchestrator: {"notify:send"}} // tightened since issuance
	_, _, refusal = f.svc.PlanRenewal(context.Background(), f.caller, run.Serial, 0)
	wantRefusal(t, refusal, policy.ScopeNotAllowed, http.StatusUnprocessableEntity)
}

func TestIssueMapsCommitTimeStoreErrors(t *testing.T) {
	cases := map[string]struct {
		err     error
		refusal string
	}{
		"blocked meanwhile":        {store.ErrBlocked, policy.PrincipalBlocked},
		"parent revoked meanwhile": {store.ErrParentRevoked, policy.ParentInvalid},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			plan, _, _ := f.svc.PlanIssue(context.Background(), f.caller, runRequest("run_commit"))
			f.store.issueErr = tc.err
			_, refusal, err := f.svc.Issue(context.Background(), f.caller, plan, Idempotency{Key: "k", Fingerprint: "fp"})
			if err != nil || refusal == nil || refusal.Type != tc.refusal {
				t.Fatalf("got %v, %v; want refusal %s", refusal, err, tc.refusal)
			}
		})
	}
	t.Run("replay passes through as an error", func(t *testing.T) {
		f := newFixture(t)
		plan, _, _ := f.svc.PlanIssue(context.Background(), f.caller, runRequest("run_commit"))
		f.store.issueErr = &store.ReplayError{Record: store.IdempotencyRecord{Key: "k", Body: []byte(`{}`)}}
		_, refusal, err := f.svc.Issue(context.Background(), f.caller, plan, Idempotency{Key: "k", Fingerprint: "fp"})
		var replay *store.ReplayError
		if refusal != nil || !errors.As(err, &replay) {
			t.Fatalf("got %v, %v; want the replay error", refusal, err)
		}
	})
}

func TestIssueAuditsTheCertificate(t *testing.T) {
	f := newFixture(t)
	run := f.issue(t, runRequest("run_audit"), "k-run")
	entries, _ := f.store.Audit(context.Background())
	last := entries[len(entries)-1]
	if last.Action != audit.ActionIssue || last.Outcome != audit.OutcomeOK || last.Serial != run.Serial ||
		last.Sub != "user-1" || last.ClientID != "mandate-agent" || last.Detail["kind"] != delegation.KindRun ||
		last.Detail["not_after"] != run.NotAfter || last.Detail["max_amount_minor"] != "100000" {
		t.Fatalf("audit entry %+v", last)
	}
}
