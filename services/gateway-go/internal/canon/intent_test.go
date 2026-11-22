package canon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type vectors struct {
	Canonicalization []struct {
		Name       string            `json:"name"`
		Input      map[string]string `json:"input"`
		Canonical  string            `json:"canonical"`
		IntentHash string            `json:"intent_hash"`
	} `json:"canonicalization"`
	Valid []struct {
		Name       string          `json:"name"`
		Input      json.RawMessage `json:"input"`
		IntentHash string          `json:"intent_hash"`
	} `json:"valid"`
	Invalid []struct {
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	} `json:"invalid"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "contracts", "testdata", "intent-vectors.json"))
	if err != nil {
		t.Fatalf("golden vectors: %v", err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Canonicalization) == 0 || len(v.Valid) == 0 || len(v.Invalid) == 0 {
		t.Fatal("golden vectors are empty")
	}
	return v
}

func TestCanonicalizationMatchesGoldenVectors(t *testing.T) {
	for _, c := range loadVectors(t).Canonicalization {
		t.Run(c.Name, func(t *testing.T) {
			if got := CanonicalMap(c.Input); got != c.Canonical {
				t.Fatalf("canonical\n got %q\nwant %q", got, c.Canonical)
			}
			if got := HashMap(c.Input); got != c.IntentHash {
				t.Fatalf("hash got %s want %s", got, c.IntentHash)
			}
		})
	}
}

func TestValidVectorsParseAndHash(t *testing.T) {
	for _, c := range loadVectors(t).Valid {
		t.Run(c.Name, func(t *testing.T) {
			in, err := ParseIntent(c.Input)
			if err != nil {
				t.Fatalf("expected valid: %v", err)
			}
			if in.Hash() != c.IntentHash {
				t.Fatalf("hash got %s want %s", in.Hash(), c.IntentHash)
			}
		})
	}
}

func TestInvalidVectorsAreRejected(t *testing.T) {
	for _, c := range loadVectors(t).Invalid {
		t.Run(c.Name, func(t *testing.T) {
			if _, err := ParseIntent(c.Input); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestAmountMinor(t *testing.T) {
	for amount, want := range map[string]int64{"0.01": 1, "1450.00": 145000, "999999999999.99": 99999999999999} {
		got, err := Intent{Amount: amount}.AmountMinor()
		if err != nil || got != want {
			t.Fatalf("%s: got %d %v want %d", amount, got, err, want)
		}
	}
}
