package delegation

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestEveryLeafByteChangeIsRejectedOrHarmless: for each accepted golden vector, changing any single
// byte of the leaf (every position, several bit patterns) is rejected, or accepted with exactly the
// same claims (only unsigned bytes such as an ECDSA signature re-encoding could do that).
func TestEveryLeafByteChangeIsRejectedOrHarmless(t *testing.T) {
	vf, roots, inters := loadVectors(t)
	checked := 0
	for _, v := range vf.Vectors {
		if v.Expected != "accept" {
			continue
		}
		base := Verify(v.input(roots, inters))
		if !base.OK {
			t.Fatalf("%s: golden accept rejected: %s", v.ID, base.Reason)
		}
		entries := parseHeader(v.Header)
		leaf, err := base64.RawURLEncoding.DecodeString(entries[0])
		if err != nil {
			t.Fatal(err)
		}
		for pos := range leaf {
			for _, mask := range []byte{0x01, 0x80, 0xff} {
				d := append([]byte(nil), leaf...)
				d[pos] ^= mask
				e := append([]string{base64.RawURLEncoding.EncodeToString(d)}, entries[1:]...)
				in := v.input(roots, inters)
				in.Header = EncodeHeader(decodeAll(t, e)...)
				got := Verify(in)
				checked++
				if got.OK && !reflect.DeepEqual(got.Leaf, base.Leaf) {
					t.Fatalf("%s: byte %d ^ %#x accepted with different claims", v.ID, pos, mask)
				}
			}
		}
	}
	if checked < 1000 {
		t.Fatalf("only %d mutations checked", checked)
	}
	t.Logf("%d single-byte leaf mutations checked", checked)
}

// TestHostileSizesAreRejectedQuickly (CX-2 resource test): a 1 MB header, 100 certificates, and
// 100 tiny entries inside the size limit are all malformed (R1) within a small time budget, before
// any certificate is parsed.
func TestHostileSizesAreRejectedQuickly(t *testing.T) {
	vf, roots, inters := loadVectors(t)
	base := vf.Vectors[0]
	leaf := parseHeader(base.Header)[0]
	many := make([]string, 100)
	tiny := make([]string, 100)
	for i := range many {
		many[i], tiny[i] = leaf, "AA"
	}
	manyJSON, _ := json.Marshal(many)
	tinyJSON, _ := json.Marshal(tiny)
	for name, header := range map[string]string{
		"1 MB header":                `["` + strings.Repeat("A", 1<<20) + `"]`,
		"100 certificates":           string(manyJSON),
		"100 entries within 8 KiB":   string(tinyJSON),
		"1 MB of nested JSON arrays": strings.Repeat("[", 1<<20),
	} {
		in := base.input(roots, inters)
		in.Header = header
		start := time.Now()
		got := Verify(in)
		if d := time.Since(start); d > 200*time.Millisecond {
			t.Errorf("%s: took %s", name, d)
		}
		if got.Reason != Malformed || got.Rule != "R1" {
			t.Errorf("%s: %s %s, want malformed R1", name, got.Reason, got.Rule)
		}
	}
}

func decodeAll(t *testing.T, entries []string) [][]byte {
	out := make([][]byte, len(entries))
	for i, e := range entries {
		d, err := base64.RawURLEncoding.DecodeString(e)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = d
	}
	return out
}
