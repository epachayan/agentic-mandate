// Package ca holds the trust authority intermediate and issues agent certificates
// (contracts/delegation.md section 2). The intermediate private key is reached only through the
// Signer interface, so a KMS-backed signer can replace the file signer without touching issuance.
// This package signs agent certificates and nothing else.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/delegation"
)

// Signer signs SHA-256 digests with the intermediate key. crypto.Signer is the interface KMS
// clients already implement.
type Signer interface {
	crypto.Signer
}

// LoadFileSigner reads a PEM EC P-256 private key (SEC 1 or PKCS #8) from path.
func LoadFileSigner(path string) (Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, errors.New("intermediate key: no PEM block")
	}
	var key any
	switch b.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(b.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	default:
		return nil, fmt.Errorf("intermediate key: unexpected PEM type %q", b.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("intermediate key: %w", err)
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("intermediate key: must be EC P-256")
	}
	return ec, nil
}

// Authority is the online intermediate CA.
type Authority struct {
	Intermediate *x509.Certificate
	Signer       Signer
	Rand         io.Reader
}

// New checks that the signer's public key matches the intermediate certificate and that the
// intermediate has the contract's shape (CA true, pathLen 0, ECDSA P-256).
func New(intermediate *x509.Certificate, s Signer) (*Authority, error) {
	pub, ok := s.Public().(*ecdsa.PublicKey)
	ipub, iok := intermediate.PublicKey.(*ecdsa.PublicKey)
	if !ok || !iok || !pub.Equal(ipub) {
		return nil, errors.New("intermediate key does not match the intermediate certificate")
	}
	if !intermediate.IsCA || intermediate.MaxPathLen != 0 || !intermediate.MaxPathLenZero {
		return nil, errors.New("intermediate must be CA true with pathLen 0")
	}
	return &Authority{Intermediate: intermediate, Signer: s, Rand: rand.Reader}, nil
}

// Spec is one certificate to issue. Claims.JTI is filled in by Issue.
type Spec struct {
	Claims    delegation.Claims
	SAN       string
	PublicKey crypto.PublicKey // the caller's SVID public key (ADR D19); must be EC P-256
	NotBefore time.Time
	NotAfter  time.Time
}

// Issued is the result of Issue.
type Issued struct {
	DER    []byte
	Serial string
	Claims delegation.Claims
}

// ErrBadSpec is returned for a specification that would break the certificate profile.
var ErrBadSpec = errors.New("invalid certificate specification")

// Issue builds, signs and self-checks one agent certificate.
func (a *Authority) Issue(spec Spec) (Issued, error) {
	pub, ok := spec.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return Issued{}, fmt.Errorf("%w: subject key must be EC P-256", ErrBadSpec)
	}
	if !delegation.ValidSPIFFE(spec.SAN) {
		return Issued{}, fmt.Errorf("%w: SAN %q", ErrBadSpec, spec.SAN)
	}
	if !spec.NotAfter.After(spec.NotBefore) || spec.NotAfter.After(a.Intermediate.NotAfter) {
		return Issued{}, fmt.Errorf("%w: validity", ErrBadSpec)
	}
	serial, err := randomSerial(a.Rand)
	if err != nil {
		return Issued{}, err
	}
	claims := spec.Claims
	claims.JTI = delegation.SerialHex(serial)
	payload := claims.Canonical()
	if delegation.ParseClaims(payload, claims.JTI) == nil {
		return Issued{}, fmt.Errorf("%w: claims do not satisfy the contract", ErrBadSpec)
	}
	extValue, err := asn1.Marshal(payload)
	if err != nil {
		return Issued{}, err
	}
	u, err := url.Parse(spec.SAN)
	if err != nil {
		return Issued{}, fmt.Errorf("%w: %w", ErrBadSpec, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"Mandate"}, OrganizationalUnit: []string{"agent"}, CommonName: claims.JTI},
		NotBefore:             spec.NotBefore,
		NotAfter:              spec.NotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{u},
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		ExtraExtensions:       []pkix.Extension{{Id: delegation.PlaceholderOID, Critical: true, Value: extValue}},
	}
	draft, err := x509.CreateCertificate(a.Rand, tmpl, a.Intermediate, pub, a.Signer)
	if err != nil {
		return Issued{}, err
	}
	der, err := a.resignWithClaimsOID(draft)
	if err != nil {
		return Issued{}, err
	}
	return Issued{DER: der, Serial: claims.JTI, Claims: claims}, nil
}

// resignWithClaimsOID puts the real claims OID into the TBSCertificate and signs it again. Go
// cannot encode the UUID-arc OID itself (see pkg/delegation/oidshim.go).
func (a *Authority) resignWithClaimsOID(draft []byte) ([]byte, error) {
	var outer struct {
		TBS       asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	if rest, err := asn1.Unmarshal(draft, &outer); err != nil || len(rest) != 0 {
		return nil, errors.New("draft certificate does not parse")
	}
	tbs, err := delegation.SwapPlaceholderForClaimsOID(outer.TBS.FullBytes)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(tbs)
	sig, err := a.Signer.Sign(a.Rand, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, outer.Algorithm, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
}

// randomSerial returns 128 random bits with the top bit cleared, never zero (contracts section 2).
func randomSerial(r io.Reader) (*big.Int, error) {
	var b [16]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		b[0] &= 0x7f
		n := new(big.Int).SetBytes(b[:])
		if n.Sign() > 0 {
			return n, nil
		}
	}
}
