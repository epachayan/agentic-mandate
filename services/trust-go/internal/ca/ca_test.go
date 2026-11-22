package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/delegation"
	"github.com/epachayan/agentic-mandate/trust/internal/testpki"
)

const workload = "spiffe://mandate.internal/ns/mandate/sa/orchestrator"

func runClaims() delegation.Claims {
	return delegation.Claims{V: 1, Kind: "run", Sub: "user-1", Workload: workload, RunID: "run_abc",
		Scopes:   []string{"approvals:request", "mail:read", "notify:send", "payees:read", "payments:initiate"},
		Currency: "INR", MaxAmountMinor: 10_000_000}
}

func verify(t *testing.T, p *testpki.PKI, req delegation.Request, ders ...[]byte) delegation.Result {
	t.Helper()
	return delegation.Verify(delegation.Input{
		Header: delegation.EncodeHeader(append(ders, p.Inter.Raw)...), Roots: []*x509.Certificate{p.Root},
		Intermediate: []*x509.Certificate{p.Inter}, Now: time.Now(),
		Revocation: delegation.Revocation{IssuedAt: time.Now()}, PeerID: workload, TokenSub: "user-1", Request: req,
	})
}

func TestIssuedRunAndPaymentCertificatesVerify(t *testing.T) {
	p := testpki.New(t)
	a, err := New(p.Inter, p.InterKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	run, err := a.Issue(Spec{Claims: runClaims(), SAN: workload + "/run/run_abc", PublicKey: &p.SVIDKey.PublicKey,
		NotBefore: now.Add(-30 * time.Second), NotAfter: now.Add(30 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if got := verify(t, p, delegation.Request{Scope: "mail:read"}, run.DER); !got.OK {
		t.Fatalf("run certificate rejected: %s %s", got.Rule, got.Reason)
	}
	pc := delegation.Claims{V: 1, Kind: "payment", Sub: "user-1", Workload: workload, RunID: "run_abc",
		Scopes: []string{"payments:initiate"}, Currency: "INR", MaxAmountMinor: 245000, PayeeID: "pye_1", ParentSerial: run.Serial}
	pay, err := a.Issue(Spec{Claims: pc, SAN: workload + "/run/run_abc/pay/1", PublicKey: &p.SVIDKey.PublicKey,
		NotBefore: now.Add(-30 * time.Second), NotAfter: now.Add(10 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	req := delegation.Request{Scope: "payments:initiate", Payment: &delegation.Payment{PayeeID: "pye_1", Currency: "INR", AmountMinor: 245000}}
	if got := verify(t, p, req, pay.DER, run.DER); !got.OK {
		t.Fatalf("payment certificate rejected: %s %s", got.Rule, got.Reason)
	}
}

func TestProfile(t *testing.T) {
	p := testpki.New(t)
	a, _ := New(p.Inter, p.InterKey)
	now := time.Now()
	is, err := a.Issue(Spec{Claims: runClaims(), SAN: workload + "/run/run_abc", PublicKey: &p.SVIDKey.PublicKey,
		NotBefore: now, NotAfter: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := delegation.ParseCertificate(is.DER)
	if err != nil {
		t.Fatal(err)
	}
	if c.IsCA || !c.BasicConstraintsValid || c.SignatureAlgorithm != x509.ECDSAWithSHA256 || len(c.URIs) != 1 {
		t.Fatalf("profile: ca=%v bc=%v alg=%v uris=%v", c.IsCA, c.BasicConstraintsValid, c.SignatureAlgorithm, c.URIs)
	}
	if !c.PublicKey.(*ecdsa.PublicKey).Equal(&p.SVIDKey.PublicKey) {
		t.Fatal("certificate key is not the caller's SVID key")
	}
	if c.SerialNumber.BitLen() > 127 || delegation.SerialHex(c.SerialNumber) != is.Serial {
		t.Fatalf("serial %s", is.Serial)
	}
	found := false
	for _, e := range c.Extensions {
		if e.Id.Equal(delegation.PlaceholderOID) {
			found = e.Critical
		}
	}
	if !found {
		t.Fatal("claims extension missing or not critical")
	}
}

func TestRefusesBadSpecs(t *testing.T) {
	p := testpki.New(t)
	a, _ := New(p.Inter, p.InterKey)
	now := time.Now()
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	base := Spec{Claims: runClaims(), SAN: workload + "/run/run_abc", PublicKey: &p.SVIDKey.PublicKey, NotBefore: now, NotAfter: now.Add(time.Minute)}
	cases := map[string]func(s *Spec){
		"rsa key":            func(s *Spec) { s.PublicKey = &rsaKey.PublicKey },
		"p384 key":           func(s *Spec) { s.PublicKey = &p384.PublicKey },
		"bad san":            func(s *Spec) { s.SAN = "https://x" },
		"after intermediate": func(s *Spec) { s.NotAfter = p.Inter.NotAfter.Add(time.Hour) },
		"empty validity":     func(s *Spec) { s.NotAfter = s.NotBefore },
		"claims invalid":     func(s *Spec) { s.Claims.Scopes = []string{"payments:any"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := base
			mutate(&s)
			if _, err := a.Issue(s); !errors.Is(err, ErrBadSpec) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestNewRejectsMismatchedKey(t *testing.T) {
	p := testpki.New(t)
	if _, err := New(p.Inter, p.RootKey); err == nil {
		t.Fatal("signer that does not match the intermediate accepted")
	}
	if _, err := New(p.Root, p.RootKey); err == nil {
		t.Fatal("root (pathLen 1) accepted as the intermediate")
	}
}
