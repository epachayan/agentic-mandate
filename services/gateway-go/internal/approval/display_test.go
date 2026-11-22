package approval

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/epachayan/agentic-mandate/gateway/internal/model"
)

// TestSanitizeDisplayVectors pins the prompt text rule shared with the bank (ADR D30).
func TestSanitizeDisplayVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "contracts", "testdata", "approval-display-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name, Input, Want string
			Max               int
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 16 {
		t.Fatalf("only %d vectors", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		var got string
		switch c.Max {
		case 60:
			got = sanitizeDisplay(model.Display{PayeeName: c.Input}).PayeeName
		case 24:
			got = sanitizeDisplay(model.Display{MaskedAccount: c.Input}).MaskedAccount
		default:
			t.Fatalf("%s: unexpected max %d", c.Name, c.Max)
		}
		if got != c.Want {
			t.Errorf("%s: got %q want %q", c.Name, got, c.Want)
		}
	}
}

// TestAssertionSignsTheShownDisplay: the bank can only compare what the user saw if the gateway
// signs exactly the sanitised text it put in the prompt.
func TestAssertionSignsTheShownDisplay(t *testing.T) {
	s, st, _, _ := setup(t)
	a, err := s.Create(context.Background(), user, "k1", req())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.HandleReply(context.Background(), "wamid.r1", user.Phone, "apv:"+a.ID+":approve"); err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.ParseSigned(decided(t, st)[0].Assertion, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Display *model.Display `json:"display"`
	}
	if err := tok.Claims(&s.Key.Private.PublicKey, &c); err != nil {
		t.Fatal(err)
	}
	want := model.Display{PayeeName: "BESCOM", MaskedAccount: "XXXX1234"} // req() sends "BESCOM\n"
	if c.Display == nil || *c.Display != want || a.Display != want {
		t.Fatalf("signed display %+v, stored %+v, want %+v", c.Display, a.Display, want)
	}
}
