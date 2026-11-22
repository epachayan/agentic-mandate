package httpapi

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/delegation"
)

// TestRevokingAnAncestorRevokesTheDescendant (CX-2 property): payment certificates under runs (one
// run renewed, so two run serials share a run_id) fail verification once any ancestor is revoked:
// the run's serial, its run_id, its sub, or the intermediate. Certificates without a revoked ancestor
// keep verifying.
func TestRevokingAnAncestorRevokesTheDescendant(t *testing.T) {
	rng := rand.New(rand.NewSource(20261120))
	used := map[string]int{}
	for it := 0; it < 12; it++ {
		h := newHarness(t)
		sub := fmt.Sprintf("u-prop-%d", it)
		other := fmt.Sprintf("u-other-%d", it)
		issue := h.token(sub, "mandate-agent", ScopeIssue)
		run := h.issueRun(t, sub, "run_prop")
		renewed := h.call("POST", "/v1/agents/"+run.body["serial"].(string)+":renew", orch, issue, "renew:run_prop:1", nil)
		if renewed.status != 201 {
			t.Fatalf("renew: %d %s", renewed.status, renewed.raw)
		}
		bystander := h.issueRun(t, other, "run_other")
		type kid struct {
			header string
			parent string // "old", "new" or "other"
		}
		var kids []kid
		for i, parent := range []struct {
			name string
			r    resp
			tok  string
		}{{"old", run, issue}, {"new", renewed, issue}, {"other", bystander, h.token(other, "mandate-agent", ScopeIssue)}} {
			for j := 0; j < 1+rng.Intn(3); j++ {
				r := h.call("POST", "/v1/agents", orch, parent.tok, fmt.Sprintf("pay:%d:%d:%d", it, i, j), h.payBody(parent.r, 1000))
				if r.status != 201 {
					t.Fatalf("payment: %d %s", r.status, r.raw)
				}
				kids = append(kids, kid{r.body["header"].(string), parent.name})
			}
		}
		anyTok := h.token("op", "mandate-operator", ScopeRevokeAny)
		selector := []string{"serial", "run_id", "sub", "intermediate"}[rng.Intn(4)]
		used[selector]++
		body := map[string]any{"by": selector, "reason": "property"}
		revoked := map[string]bool{}
		switch selector {
		case "serial":
			body["value"], revoked["old"] = run.body["serial"], true
		case "run_id":
			body["value"], revoked["old"], revoked["new"] = "run_prop", true, true
		case "sub":
			body["value"], revoked["old"], revoked["new"] = sub, true, true
		case "intermediate":
			body["by"], body["value"] = "serial", delegation.SerialHex(h.pki.Inter.SerialNumber)
			revoked["old"], revoked["new"], revoked["other"] = true, true, true
		}
		if r := h.call("POST", "/v1/revocations", operator, anyTok, fmt.Sprintf("rev:prop:%d", it), body); r.status != 200 {
			t.Fatalf("revoke by %s: %d %s", selector, r.status, r.raw)
		}
		serials, _, err := h.st.Revoked(context.Background(), time.Now(), 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		list := delegation.Revocation{Serials: map[string]bool{}, IssuedAt: time.Now()}
		for _, s := range serials {
			list.Serials[s] = true
		}
		for _, k := range kids {
			who := sub
			if k.parent == "other" {
				who = other
			}
			got := delegation.Verify(delegation.Input{Header: k.header, Roots: h.api.Roots, Intermediate: h.api.Intermediates, Now: time.Now(),
				Revocation: list, PeerID: orch, TokenSub: who,
				Request: delegation.Request{Scope: "payments:initiate", Payment: &delegation.Payment{PayeeID: "pye_bescom", Currency: "INR", AmountMinor: 1000}}})
			if revoked[k.parent] && got.Reason != delegation.Revoked {
				t.Fatalf("iteration %d, revoke by %s: a child of %s run still %s", it, selector, k.parent, got.Reason)
			}
			if !revoked[k.parent] && !got.OK {
				t.Fatalf("iteration %d, revoke by %s: an unaffected child of %s run rejected: %s", it, selector, k.parent, got.Reason)
			}
		}
	}
	if len(used) != 4 {
		t.Fatalf("not every ancestor kind was revoked: %v", used)
	}
}
