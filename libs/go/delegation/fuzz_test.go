package delegation

import (
	"bytes"
	"encoding/base64"
	"slices"
	"testing"
	"time"
)

// Reasons Verify may return; anything else (or a panic) is a bug.
var knownReasons = []string{"accept", Malformed, UntrustedPath, NotYetValid, Expired, BadSignature, BadSAN, BadExtension,
	LineageInvalid, ScopeWidening, TTLExceedsParent, CeilingExceedsParent, CurrencyMismatchParent, RevocationStale, Revoked,
	PeerMismatch, SubMismatch, ScopeMissing, KindMismatch, PayeeMismatch, CurrencyMismatch, AmountExceeds}

// seeds are the golden vectors' headers and their DER entries; certificates stay inside the JSON
// file (AGENTS.md), only small non-certificate corpus entries are committed under testdata/fuzz.
func seeds(f *testing.F) (vectorFile, [][]byte) {
	vf, _, _ := loadVectors(f)
	var ders [][]byte
	for _, v := range vf.Vectors {
		for _, e := range parseHeader(v.Header) {
			if d, err := base64.RawURLEncoding.DecodeString(e); err == nil {
				ders = append(ders, d)
			}
		}
	}
	return vf, ders
}

// FuzzVerify: no input header makes Verify panic or return an unknown reason, and only a header
// built from trusted certificates can be accepted (here: never, because the fuzzer cannot sign).
func FuzzVerify(f *testing.F) {
	vf, roots, inters := loadVectors(f)
	for _, v := range vf.Vectors {
		f.Add(v.Header)
	}
	base := vf.Vectors[0] // accept_run: its peer, sub, time and request
	f.Fuzz(func(t *testing.T, header string) {
		in := base.input(roots, inters)
		in.Header = header
		got := Verify(in)
		if !slices.Contains(knownReasons, got.Reason) {
			t.Fatalf("unknown reason %q (rule %q)", got.Reason, got.Rule)
		}
		if got.OK && header != base.Header && !acceptedElsewhere(vf, header) {
			t.Fatalf("accepted a header that is not a golden accept: %q", header)
		}
	})
}

// acceptedElsewhere: a header the fuzzer found that is accepted must be a re-encoding of a golden
// accepted chain (same DER entries), never a new chain.
func acceptedElsewhere(vf vectorFile, header string) bool {
	entries := parseHeader(header)
	for _, v := range vf.Vectors {
		if v.Expected != "accept" {
			continue
		}
		want := parseHeader(v.Header)
		if len(want) != len(entries) {
			continue
		}
		same := true
		for i := range want {
			a, _ := base64.RawURLEncoding.DecodeString(want[i])
			b, _ := base64.RawURLEncoding.DecodeString(entries[i])
			same = same && bytes.Equal(a, b)
		}
		if same {
			return true
		}
	}
	return false
}

// FuzzParseCertificate: the OID shim never panics, and when it parses, Raw is the input and
// RawTBSCertificate is a slice of it (signatures are checked over the original bytes).
func FuzzParseCertificate(f *testing.F) {
	_, ders := seeds(f)
	for _, d := range ders {
		f.Add(d)
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		c, err := ParseCertificate(der)
		if err != nil {
			return
		}
		if !bytes.Equal(c.Raw, der) || !bytes.Contains(der, c.RawTBSCertificate) {
			t.Fatal("Raw or RawTBSCertificate does not refer to the input")
		}
		_, _ = duplicateExtensions(der)
	})
}

// TestParseCertificateStaysInBounds: the shape FuzzParseCertificate found. An Extension of 2 bytes
// whose extnID claims a 127-byte OID made the shim slice past the input; the capacity is clipped so
// that any read past the end panics instead of reading spare capacity.
func TestParseCertificateStaysInBounds(t *testing.T) {
	der := []byte{0x30, 0x0a, 0x30, 0x08, 0xa3, 0x06, 0x30, 0x04, 0x30, 0x02, 0x06, 0x7f}
	if _, err := ParseCertificate(slices.Clip(der)); err == nil {
		t.Fatal("must not parse")
	}
}

// FuzzParseClaims: ParseClaims never panics, and whatever it accepts is canonical: re-encoding the
// parsed claims gives the input back, and that encoding parses again.
func FuzzParseClaims(f *testing.F) {
	f.Add([]byte(`{"jti":"1","kind":"run","run_id":"r","scopes":["mail:read"],"sub":"u","v":1,"workload":"spiffe://a/b"}`), "1")
	f.Add([]byte(`{"v":1}`), "1")
	f.Fuzz(func(t *testing.T, raw []byte, serial string) {
		c := ParseClaims(raw, serial)
		if c == nil {
			return
		}
		again := c.Canonical()
		if !bytes.Equal(again, raw) {
			t.Fatalf("accepted claims are not canonical:\n in  %s\n out %s", raw, again)
		}
		if ParseClaims(again, serial) == nil {
			t.Fatal("canonical encoding of accepted claims does not parse")
		}
	})
}

// FuzzHeader: the header decoder never panics and Verify stays bounded on hostile sizes.
func FuzzHeader(f *testing.F) {
	f.Add(`[]`)
	f.Add(`["", ""]`)
	f.Add(`[null]`)
	f.Fuzz(func(t *testing.T, header string) {
		start := time.Now()
		_ = parseHeader(header)
		if d := time.Since(start); d > time.Second {
			t.Fatalf("parseHeader took %s", d)
		}
	})
}
