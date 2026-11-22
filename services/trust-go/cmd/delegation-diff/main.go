// Command delegation-diff prints the Go verifier's verdict for every case in a delegation vector file
// (contracts/tools/delegation_diff.py compares it with the Python and C# verifiers). One JSON object
// per line: {"id": ..., "reason": ..., "rule": ...}.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/delegation"
)

type vector struct {
	ID         string `json:"id"`
	Header     string `json:"header"`
	Now        int64  `json:"now"`
	Revocation struct {
		Serials  []string `json:"serials"`
		IssuedAt int64    `json:"issued_at"`
	} `json:"revocation"`
	MaxStaleness int    `json:"max_staleness_seconds"`
	Peer         string `json:"peer_spiffe_id"`
	Sub          string `json:"token_sub"`
	Request      struct {
		Scope   string `json:"scope"`
		Payment *struct {
			PayeeID     string `json:"payee_id"`
			Currency    string `json:"currency"`
			AmountMinor int64  `json:"amount_minor"`
		} `json:"payment"`
	} `json:"request"`
	Bundle string `json:"trust_bundle_pem"` // optional per-vector override
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: delegation-diff <cases.json>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var f struct {
		Bundle  string   `json:"trust_bundle_pem"`
		Vectors []vector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	roots, inters, err := delegation.SplitBundle([]byte(f.Bundle))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	out := json.NewEncoder(os.Stdout)
	for _, v := range f.Vectors {
		roots, inters := roots, inters
		if v.Bundle != "" {
			if roots, inters, err = delegation.SplitBundle([]byte(v.Bundle)); err != nil {
				fmt.Fprintln(os.Stderr, v.ID, err)
				os.Exit(2)
			}
		}
		rev := delegation.Revocation{Serials: map[string]bool{}, IssuedAt: time.Unix(v.Revocation.IssuedAt, 0)}
		for _, s := range v.Revocation.Serials {
			rev.Serials[s] = true
		}
		in := delegation.Input{Header: v.Header, Roots: roots, Intermediate: inters, Now: time.Unix(v.Now, 0), Revocation: rev,
			MaxStaleness: time.Duration(v.MaxStaleness) * time.Second, PeerID: v.Peer, TokenSub: v.Sub,
			Request: delegation.Request{Scope: v.Request.Scope}}
		if p := v.Request.Payment; p != nil {
			in.Request.Payment = &delegation.Payment{PayeeID: p.PayeeID, Currency: p.Currency, AmountMinor: p.AmountMinor}
		}
		r := delegation.Verify(in)
		_ = out.Encode(map[string]string{"id": v.ID, "reason": r.Reason, "rule": r.Rule})
	}
}
