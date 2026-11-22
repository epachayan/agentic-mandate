package delegation

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type vectorFile struct {
	TrustBundlePEM string   `json:"trust_bundle_pem"`
	Vectors        []vector `json:"vectors"`
}

type vector struct {
	ID           string `json:"id"`
	Expected     string `json:"expected"`
	ExpectedRule string `json:"expected_rule"`
	Header       string `json:"header"`
	Now          int64  `json:"now"`
	Revocation   struct {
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
	Bundle string `json:"trust_bundle_pem"` // optional per-vector override of the file's bundle
}

// VectorsPath is the golden vector file, found relative to this source file.
func vectorsPath(t testing.TB) string {
	_, here, _, _ := runtime.Caller(0)
	p := filepath.Join(filepath.Dir(here), "..", "..", "..", "contracts", "testdata", "delegation-vectors.json")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("golden vectors not found at %s: %v", p, err)
	}
	return p
}

func loadVectors(t testing.TB) (vectorFile, []*x509.Certificate, []*x509.Certificate) {
	raw, err := os.ReadFile(vectorsPath(t))
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	roots, inters, err := SplitBundle([]byte(vf.TrustBundlePEM))
	if err != nil {
		t.Fatal(err)
	}
	return vf, roots, inters
}

func (v vector) input(roots, inters []*x509.Certificate) Input {
	if v.Bundle != "" {
		var err error
		if roots, inters, err = SplitBundle([]byte(v.Bundle)); err != nil {
			panic(fmt.Sprintf("vector %s: bundle: %v", v.ID, err))
		}
	}
	rev := Revocation{Serials: map[string]bool{}, IssuedAt: time.Unix(v.Revocation.IssuedAt, 0)}
	for _, s := range v.Revocation.Serials {
		rev.Serials[s] = true
	}
	in := Input{Header: v.Header, Roots: roots, Intermediate: inters, Now: time.Unix(v.Now, 0), Revocation: rev,
		MaxStaleness: time.Duration(v.MaxStaleness) * time.Second, PeerID: v.Peer, TokenSub: v.Sub,
		Request: Request{Scope: v.Request.Scope}}
	if p := v.Request.Payment; p != nil {
		in.Request.Payment = &Payment{PayeeID: p.PayeeID, Currency: p.Currency, AmountMinor: p.AmountMinor}
	}
	return in
}

func TestGoldenVectors(t *testing.T) {
	vf, roots, inters := loadVectors(t)
	if len(vf.Vectors) < 40 {
		t.Fatalf("only %d vectors", len(vf.Vectors))
	}
	for _, v := range vf.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			got := Verify(v.input(roots, inters))
			if got.Reason != v.Expected {
				t.Fatalf("expected %s (%s), got %s (%s)", v.Expected, v.ExpectedRule, got.Reason, got.Rule)
			}
			if v.Expected != "accept" && got.Rule != v.ExpectedRule {
				t.Fatalf("expected rule %s, got %s", v.ExpectedRule, got.Rule)
			}
		})
	}
}

// TestMutationEachRuleCaught disables one rule at a time; at least one vector must then fail.
// A rule no vector catches is a check that cannot fail (AGENTS.md).
func TestMutationEachRuleCaught(t *testing.T) {
	vf, roots, inters := loadVectors(t)
	var table []string
	for _, r := range rules {
		var caught []string
		for _, v := range vf.Vectors {
			in := v.input(roots, inters)
			in.skip = map[string]bool{r.id: true}
			if got := Verify(in); got.Reason != v.Expected {
				caught = append(caught, fmt.Sprintf("%s (%s -> %s)", v.ID, v.Expected, got.Reason))
			}
		}
		if len(caught) == 0 {
			t.Errorf("no vector fails with %s disabled", r.id)
			continue
		}
		table = append(table, fmt.Sprintf("| %s | %d | %s |", r.id, len(caught), caught[0]))
	}
	t.Log("\n| Rule disabled | Vectors that fail | Example |\n|---|---|---|\n" + strings.Join(table, "\n"))
}

func TestHeaderRoundTrip(t *testing.T) {
	got := EncodeHeader([]byte{1, 2, 3}, []byte{0xff})
	if got != `["AQID","_w"]` {
		t.Fatalf("got %q", got)
	}
}

// TestPlaceholderInInputIsRejected: an extension whose extnID already is the Go-internal placeholder
// (here: a real certificate with its claims OID replaced by the placeholder) is refused, so nothing
// can be smuggled in as a second claims extension. The placeholder's bytes inside an extension
// value are just data (vector cx1_shim_placeholder_in_opaque_extension, CXR-12).
func TestPlaceholderInInputIsRejected(t *testing.T) {
	vf, _, _ := loadVectors(t)
	var leaf []byte
	for _, v := range vf.Vectors {
		if v.ID == "accept_run" {
			leaf, _ = base64.RawURLEncoding.DecodeString(parseHeader(v.Header)[0])
		}
	}
	der := bytes.Replace(leaf, claimsOIDDER, placeholderDER, 1)
	if bytes.Equal(der, leaf) {
		t.Fatal("test certificate has no claims OID")
	}
	if _, err := ParseCertificate(der); !errors.Is(err, ErrPlaceholderPresent) {
		t.Fatalf("got %v", err)
	}
}

func TestBundleSplit(t *testing.T) {
	_, roots, inters := loadVectors(t)
	if len(roots) != 1 || len(inters) != 1 {
		t.Fatalf("roots %d intermediates %d", len(roots), len(inters))
	}
	if _, _, err := SplitBundle(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})); err == nil {
		t.Fatal("garbage bundle accepted")
	}
}
