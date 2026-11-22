// Package keys holds the trust authority's JWS signing key, used for revocation lists and audit
// checkpoints only (contracts/delegation.md sections 8 and 9). It is a different key from the
// intermediate CA key.
package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"
)

// JWSKey signs compact JWS with ES256.
type JWSKey struct {
	Key *ecdsa.PrivateKey
	KID string
}

// ParsePEM reads an EC P-256 private key (SEC 1 or PKCS #8). kid defaults to the RFC 7638 thumbprint.
func ParsePEM(raw []byte, kid string) (*JWSKey, error) {
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, errors.New("signing key: no PEM block")
	}
	var k any
	var err error
	switch b.Type {
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(b.Bytes)
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	default:
		return nil, fmt.Errorf("signing key: unexpected PEM type %q", b.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("signing key: must be EC P-256")
	}
	return New(ec, kid)
}

// New wraps an existing key.
func New(k *ecdsa.PrivateKey, kid string) (*JWSKey, error) {
	if kid == "" {
		tp, err := (&jose.JSONWebKey{Key: &k.PublicKey}).Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, err
		}
		kid = base64.RawURLEncoding.EncodeToString(tp)
	}
	return &JWSKey{Key: k, KID: kid}, nil
}

// Sign returns a compact JWS of payload with the given typ header.
func (k *JWSKey) Sign(typ string, payload []byte) (string, error) {
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader(jose.HeaderKey("kid"), k.KID)
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.Key}, opts)
	if err != nil {
		return "", err
	}
	obj, err := s.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// JWKS publishes the public key.
func (k *JWSKey) JWKS() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.Key.PublicKey, KeyID: k.KID, Algorithm: string(jose.ES256), Use: "sig"}}}
}
