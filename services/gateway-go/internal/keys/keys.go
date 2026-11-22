// Package keys holds the gateway's key material: the ES256 key that signs approval assertions,
// and the AES-256-GCM keyring that encrypts third-party credentials at rest.
package keys

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/go-jose/go-jose/v4"
)

const cryptoSHA256 = crypto.SHA256

// SigningKey is a P-256 private key with its JWKS key id.
type SigningKey struct {
	ID      string
	Private *ecdsa.PrivateKey
}

// ParseSigningKeyPEM accepts a PKCS#8 or SEC1 PEM. The key id is the RFC 7638 thumbprint unless
// one is given, so a rotated key always gets a new kid.
func ParseSigningKeyPEM(pemData []byte, kid string) (SigningKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return SigningKey{}, errors.New("signing key: no PEM block")
	}
	var priv *ecdsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return SigningKey{}, errors.New("signing key: PKCS#8 key is not ECDSA")
		}
		priv = ec
	} else if ec, err2 := x509.ParseECPrivateKey(block.Bytes); err2 == nil {
		priv = ec
	} else {
		return SigningKey{}, fmt.Errorf("signing key: %w", err)
	}
	if priv.Curve != elliptic.P256() {
		return SigningKey{}, errors.New("signing key: must be P-256 for ES256")
	}
	if kid == "" {
		t, err := (&jose.JSONWebKey{Key: priv.Public()}).Thumbprint(cryptoSHA256)
		if err != nil {
			return SigningKey{}, err
		}
		kid = base64.RawURLEncoding.EncodeToString(t)
	}
	return SigningKey{ID: kid, Private: priv}, nil
}

// GenerateSigningKey is for tests and local development only.
func GenerateSigningKey() (SigningKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return SigningKey{}, err
	}
	t, err := (&jose.JSONWebKey{Key: priv.Public()}).Thumbprint(cryptoSHA256)
	if err != nil {
		return SigningKey{}, err
	}
	return SigningKey{ID: base64.RawURLEncoding.EncodeToString(t), Private: priv}, nil
}

// JWKS publishes the public half of the active key and any retired keys still in their window.
func JWKS(active SigningKey, retired ...*ecdsa.PublicKey) jose.JSONWebKeySet {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: active.Private.Public(), KeyID: active.ID, Algorithm: "ES256", Use: "sig"}}}
	for _, pub := range retired {
		t, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(cryptoSHA256)
		if err != nil {
			continue
		}
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: pub, KeyID: base64.RawURLEncoding.EncodeToString(t), Algorithm: "ES256", Use: "sig"})
	}
	return set
}

// Keyring encrypts small secrets (OAuth refresh tokens) with AES-256-GCM.
//
// Ciphertext format: "v1.<key id>.<base64url(nonce || sealed)>". The additional data binds a
// ciphertext to its owner (the user's sub), so a row copied to another user does not decrypt.
// In production the key-encryption keys come from a KMS-backed secret; rotation adds a new active
// id and keeps old ids for decryption until a re-encryption job has rewritten the rows.
type Keyring struct {
	active string
	aeads  map[string]cipher.AEAD
}

// NewKeyring takes key id -> 32-byte key, plus the id used for new ciphertexts.
func NewKeyring(keysByID map[string][]byte, active string) (*Keyring, error) {
	if _, ok := keysByID[active]; !ok {
		return nil, fmt.Errorf("keyring: active key %q not present", active)
	}
	kr := &Keyring{active: active, aeads: map[string]cipher.AEAD{}}
	for id, k := range keysByID {
		if strings.Contains(id, ".") || id == "" {
			return nil, fmt.Errorf("keyring: invalid key id %q", id)
		}
		if len(k) != 32 {
			return nil, fmt.Errorf("keyring: key %q must be 32 bytes, got %d", id, len(k))
		}
		block, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		kr.aeads[id] = aead
	}
	return kr, nil
}

// Seal encrypts plaintext for owner.
func (k *Keyring) Seal(plaintext []byte, owner string) (string, error) {
	aead := k.aeads[k.active]
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, plaintext, []byte(owner))
	return "v1." + k.active + "." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open decrypts a ciphertext produced by Seal for the same owner.
func (k *Keyring) Open(ciphertext, owner string) ([]byte, error) {
	parts := strings.SplitN(ciphertext, ".", 3)
	if len(parts) != 3 || parts[0] != "v1" {
		return nil, errors.New("keyring: unknown ciphertext format")
	}
	aead, ok := k.aeads[parts[1]]
	if !ok {
		return nil, fmt.Errorf("keyring: key %q not available", parts[1])
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(raw) < aead.NonceSize() {
		return nil, errors.New("keyring: malformed ciphertext")
	}
	pt, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(owner))
	if err != nil {
		return nil, errors.New("keyring: decryption failed")
	}
	return pt, nil
}

// ActiveID reports which key new ciphertexts use; rows with another id are due for re-encryption.
func (k *Keyring) ActiveID() string { return k.active }
