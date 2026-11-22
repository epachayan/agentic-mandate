package revoke

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"github.com/epachayan/agentic-mandate/libs/go/revocationlist"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/keys"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

const (
	orch = "spiffe://mandate.internal/ns/mandate/sa/orchestrator"
	gw   = "spiffe://mandate.internal/ns/mandate/sa/gateway"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func setup(t *testing.T) (*Service, *store.Memory, *clock) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jk, _ := keys.New(k, "")
	st := store.NewMemory()
	c := &clock{time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)}
	ctx := context.Background()
	add := func(serial, kind, workload, run, parent string) {
		cert := store.Certificate{Serial: serial, Kind: kind, Subject: "u1", Workload: workload, RunID: run, ParentSerial: parent,
			IssuedAt: c.t, NotAfter: c.t.Add(30 * time.Minute), DER: []byte{0}}
		if err := st.Issue(ctx, cert, store.IdempotencyRecord{Workload: workload, Key: "k" + serial, Fingerprint: "f"}, audit.Entry{At: c.t, Action: audit.ActionIssue}); err != nil {
			t.Fatal(err)
		}
	}
	add("a1", "run", orch, "run_1", "")
	add("b1", "payment", orch, "run_1", "a1")
	add("a2", "run", orch, "run_2", "")
	add("g1", "run", gw, "run_g", "")
	return &Service{Store: st, Key: jk, Issuer: "https://trust-authority.mandate.internal", Now: c.now}, st, c
}

var plain = Caller{Workload: orch, ClientID: "mandate-agent", Sub: "u1"}
var operator = Caller{Workload: "spiffe://mandate.internal/ns/mandate/sa/trust-operator", ClientID: "mandate-operator", Sub: "op", Any: true}

func TestAuthority(t *testing.T) {
	s, _, c := setup(t)
	ctx := context.Background()
	until := c.t.Add(time.Hour)
	cases := []struct {
		name   string
		caller Caller
		req    Request
		want   string // refusal type, or "" for allowed
	}{
		{"own run by run_id", plain, Request{By: "run_id", Value: "run_1"}, ""},
		{"own cert by serial", plain, Request{By: "serial", Value: "a2"}, ""},
		{"by sub needs revoke_any", plain, Request{By: "sub", Value: "u1"}, policy.RevokeNotPermitted},
		{"by workload needs revoke_any", plain, Request{By: "workload", Value: orch}, policy.RevokeNotPermitted},
		{"another workload's serial", plain, Request{By: "serial", Value: "g1"}, policy.RevokeNotPermitted},
		{"another workload's run", plain, Request{By: "run_id", Value: "run_g"}, policy.RevokeNotPermitted},
		{"unknown serial", plain, Request{By: "serial", Value: "ffff"}, policy.RevokeNotPermitted},
		{"operator by sub with block", operator, Request{By: "sub", Value: "u1", BlockUntil: &until}, ""},
		{"operator another workload", operator, Request{By: "serial", Value: "g1"}, ""},
		{"block with serial", operator, Request{By: "serial", Value: "a1", BlockUntil: &until}, policy.InvalidRequest},
		{"bad selector", operator, Request{By: "everything", Value: "x"}, policy.InvalidRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref := s.Validate(tc.caller, tc.req)
			if ref == nil {
				_, ref, _ = s.Targets(ctx, tc.caller, tc.req)
			}
			got := ""
			if ref != nil {
				got = ref.Type
			}
			if got != tc.want {
				t.Fatalf("want %q, got %q (%v)", tc.want, got, ref)
			}
		})
	}
	far := c.t.Add(25 * time.Hour)
	if ref := s.Validate(operator, Request{By: "sub", Value: "u1", BlockUntil: &far}); ref == nil || ref.Type != policy.InvalidRequest {
		t.Fatalf("block longer than 24 h accepted: %v", ref)
	}
}

func TestRevokingARunRevokesItsPaymentCertificates(t *testing.T) {
	s, _, _ := setup(t)
	serials, ref, err := s.Targets(context.Background(), plain, Request{By: "serial", Value: "a1"})
	if err != nil || ref != nil || strings.Join(serials, ",") != "a1,b1" {
		t.Fatalf("subtree: %v %v %v", serials, ref, err)
	}
}

func verifyList(t *testing.T, s *Service, jws string) map[string]any {
	t.Helper()
	obj, err := jose.ParseSignedCompact(jws, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if typ, _ := obj.Signatures[0].Protected.ExtraHeaders[jose.HeaderType].(string); typ != revocationlist.TokenType {
		t.Fatalf("typ %q", typ)
	}
	payload, err := obj.Verify(&s.Key.Key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(payload, &m)
	return m
}

func TestSignedListNumberAndETag(t *testing.T) {
	s, st, c := setup(t)
	ctx := context.Background()
	jws0, etag0, _ := s.List(ctx)
	if m := verifyList(t, s, jws0); m["number"].(float64) != 0 || len(m["serials"].([]any)) != 0 {
		t.Fatalf("empty list %v", m)
	}
	serials, _, _ := s.Targets(ctx, plain, Request{By: "run_id", Value: "run_1"})
	if _, _, err := s.Commit(ctx, plain, Request{By: "run_id", Value: "run_1", Reason: "done"}, serials, orch, "rk1", "fp"); err != nil {
		t.Fatal(err)
	}
	jws1, etag1, _ := s.List(ctx)
	m := verifyList(t, s, jws1)
	if m["number"].(float64) != 1 || etag1 == etag0 {
		t.Fatalf("after revoke: %v etag changed=%v", m, etag1 != etag0)
	}
	if got := m["serials"].([]any); len(got) != 2 || got[0] != "a1" || got[1] != "b1" {
		t.Fatalf("serials %v", got)
	}
	if _, etag, _ := s.List(ctx); etag != etag1 {
		t.Fatal("list re-signed within the re-sign interval without a change")
	}
	c.t = c.t.Add(6 * time.Second)
	jws2, etag2, _ := s.List(ctx)
	if m2 := verifyList(t, s, jws2); m2["number"].(float64) != 1 || m2["issued_at"].(float64) <= m["issued_at"].(float64) || etag2 == etag1 {
		t.Fatalf("re-sign did not refresh issued_at: %v", m2)
	}
	out, _ := st.ClaimOutbox(ctx, 10, time.Minute, c.t)
	if len(out) != 1 || !strings.Contains(string(out[0].Payload), `"type":"io.mandate.trust.revoked.v1"`) {
		t.Fatalf("event %v", out)
	}
}
