package approval

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

// TestPromptShowsTheSignedDisplay: the payee text in both prompt forms (free-form body and
// template parameters) is the sanitised display the assertion signs, next to the intent's amount
// and reference (ADR D30). Without it the bank's check would bind text the user never saw.
func TestPromptShowsTheSignedDisplay(t *testing.T) {
	s, st, wa, _ := setup(t)
	r := req()
	r.Display = model.Display{PayeeName: " BESCOM\tLtd\n", MaskedAccount: "XXXX1234 "}
	a, err := s.Create(context.Background(), user, "k1", r)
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
		Display model.Display `json:"display"`
	}
	if err := tok.Claims(&s.Key.Private.PublicKey, &c); err != nil {
		t.Fatal(err)
	}
	if c.Display != (model.Display{PayeeName: "BESCOM Ltd", MaskedAccount: "XXXX1234"}) {
		t.Fatalf("signed display %+v", c.Display)
	}
	shown := c.Display.PayeeName + " (" + c.Display.MaskedAccount + ")"
	if len(wa.bodies) != 1 || len(wa.params) != 1 {
		t.Fatalf("prompts sent: %d bodies, %d parameter sets", len(wa.bodies), len(wa.params))
	}
	if line := "₹2,500.00 to " + shown + "\nReference: BESCOM Oct\n"; !strings.Contains(wa.bodies[0], line) {
		t.Fatalf("prompt body %q does not show %q", wa.bodies[0], line)
	}
	if p := wa.params[0]; len(p) != 4 || p[0] != "₹2,500.00" || p[1] != shown || p[2] != "BESCOM Oct" {
		t.Fatalf("template parameters %q, want amount, %q, reference, expiry", p, shown)
	}
}
