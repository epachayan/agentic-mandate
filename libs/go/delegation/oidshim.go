package delegation

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
)

// Go's crypto/x509 (through Go 1.27) refuses to parse, and cannot create, a certificate whose
// extension OID has an arc above the platform int range: "x509: malformed extension OID field".
// The claims OID is a UUID arc (ADR D14), whose second arc is a 128-bit integer. Rather than give
// up the standards-conformant OID for every language, Go swaps it for a placeholder of exactly the
// same DER length before parsing, so every offset, every other field and the signed bytes stay
// where they are (ADR D14 addendum). Python and C# use the real OID directly.
//
// The placeholder lives under 2.999, the arc ITU-T reserves for examples, and spells
// "MANDATE-CLAIMS-OID" in ASCII. Input that already contains the placeholder is rejected, so an
// attacker cannot smuggle a second claims extension through the swap.

var (
	// claimsOIDDER is the DER of 2.25.319905057644264469046240087723214167632 (tag, length, content).
	claimsOIDDER = []byte{0x06, 0x14, 0x69, 0x83, 0xe1, 0xab, 0xbc, 0xc5, 0xb7, 0xa8, 0x92, 0xbf, 0xbf, 0x80, 0xe3, 0x86, 0xa0, 0xbf, 0xc1, 0xd3, 0xbc, 0x50}
	// placeholderDER encodes PlaceholderOID; same length as claimsOIDDER.
	placeholderDER = []byte{0x06, 0x14, 0x88, 0x37, 0x4d, 0x41, 0x4e, 0x44, 0x41, 0x54, 0x45, 0x2d, 0x43, 0x4c, 0x41, 0x49, 0x4d, 0x53, 0x2d, 0x4f, 0x49, 0x44}

	// PlaceholderOID stands in for the claims OID inside Go only.
	PlaceholderOID = asn1.ObjectIdentifier{2, 999, 77, 65, 78, 68, 65, 84, 69, 45, 67, 76, 65, 73, 77, 83, 45, 79, 73, 68}

	// ErrPlaceholderPresent means the input already contained the Go-internal placeholder OID.
	ErrPlaceholderPresent = errors.New("certificate contains the reserved placeholder OID")
)

// ParseCertificate parses der with extension OIDs Go cannot represent swapped for placeholders of
// the same DER length: the claims OID becomes PlaceholderOID, any other OID with an arc beyond the
// int range becomes a unique 2.999.1...n OID (so it is still an unknown extension, rejected by R6
// only when critical). Only extnID fields are touched, never bytes inside values (CXR-12, CXR-23).
// Raw and RawTBSCertificate refer to the original bytes, so signatures verify over what was signed.
func ParseCertificate(der []byte) (*x509.Certificate, error) {
	ids, err := extensionIDOffsets(der)
	if err != nil {
		return nil, err
	}
	shim := bytes.Clone(der)
	n := 0
	for _, off := range ids {
		tlvLen := 2 + int(der[off+1])
		id := der[off : off+tlvLen]
		switch {
		case bytes.Equal(id, claimsOIDDER):
			copy(shim[off:], placeholderDER)
		case len(id) >= 4 && id[2] == 0x88 && id[3] == 0x37: // input already under 2.999
			return nil, ErrPlaceholderPresent
		case !fitsInt(id[2:]):
			n++
			if tlvLen < 5 || n > 0x7f {
				return nil, errors.New("extension OID cannot be represented")
			}
			p := shim[off+2 : off+tlvLen]
			p[0], p[1] = 0x88, 0x37 // 2.999
			for i := 2; i < len(p)-1; i++ {
				p[i] = 0x01
			}
			p[len(p)-1] = byte(n)
		}
	}
	c, err := x509.ParseCertificate(shim)
	if err != nil {
		return nil, err
	}
	off := bytes.Index(shim, c.RawTBSCertificate)
	if off < 0 {
		return nil, errors.New("cannot locate TBSCertificate")
	}
	c.Raw = der
	c.RawTBSCertificate = der[off : off+len(c.RawTBSCertificate)]
	return c, nil
}

// fitsInt reports whether every arc of an OID's content octets fits in 31 bits (what
// encoding/asn1 accepts on every platform).
func fitsInt(content []byte) bool {
	run := 0
	for _, b := range content {
		run++
		if b&0x80 == 0 {
			if run > 4 {
				return false
			}
			run = 0
		}
	}
	return run == 0
}

// extensionIDOffsets returns the offset, in der, of every extension's extnID TLV. The OID TLVs
// must use short-form lengths (every OID here is under 128 bytes).
func extensionIDOffsets(der []byte) ([]int, error) {
	bad := errors.New("certificate structure")
	tlv := func(off int) (hdr, n int, ok bool) {
		if off+2 > len(der) {
			return 0, 0, false
		}
		l := int(der[off+1])
		if l < 0x80 {
			return 2, l, off+2+l <= len(der)
		}
		k := l & 0x7f
		if k == 0 || k > 3 || off+2+k > len(der) {
			return 0, 0, false
		}
		l = 0
		for _, b := range der[off+2 : off+2+k] {
			l = l<<8 | int(b)
		}
		return 2 + k, l, off+2+k+l <= len(der)
	}
	// within: the element at off, with its header and contents, ends no later than end.
	within := func(off, end int) (hdr, n int, ok bool) {
		hdr, n, ok = tlv(off)
		return hdr, n, ok && off+hdr+n <= end
	}
	h, cn, ok := within(0, len(der)) // Certificate
	if !ok {
		return nil, bad
	}
	th, tn, ok := within(h, h+cn) // TBSCertificate
	if !ok {
		return nil, bad
	}
	var out []int
	for off, end := h+th, h+th+tn; off < end; {
		fh, fn, ok := within(off, end)
		if !ok {
			return nil, bad
		}
		if der[off] == 0xa3 { // [3] EXPLICIT Extensions
			sh, sn, ok := within(off+fh, off+fh+fn)
			if !ok {
				return nil, bad
			}
			for e, eend := off+fh+sh, off+fh+sh+sn; e < eend; {
				eh, en, ok := within(e, eend)
				// the extnID is a short-form OID TLV that fits inside its Extension (found by FuzzParseCertificate)
				if !ok || en < 2 || der[e+eh] != 0x06 || der[e+eh+1] >= 0x80 || 2+int(der[e+eh+1]) > en {
					return nil, bad
				}
				out = append(out, e+eh)
				e += eh + en
			}
		}
		off += fh + fn
	}
	return out, nil
}

// SwapPlaceholderForClaimsOID returns tbs with the placeholder OID replaced by the real claims
// OID. The trust authority builds certificates with the placeholder (crypto/x509 cannot encode
// the real OID) and signs the result of this function.
func SwapPlaceholderForClaimsOID(tbs []byte) ([]byte, error) {
	if bytes.Count(tbs, placeholderDER) != 1 {
		return nil, errors.New("expected exactly one placeholder OID in the TBSCertificate")
	}
	if bytes.Contains(tbs, claimsOIDDER) {
		return nil, errors.New("TBSCertificate already contains the claims OID")
	}
	return bytes.Replace(tbs, placeholderDER, claimsOIDDER, 1), nil
}
