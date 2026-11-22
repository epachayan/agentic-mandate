// Package testpki builds a throwaway root, intermediate and SVID keys for tests. Keys exist only
// in memory; nothing is written to disk.
package testpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// PKI is a root and a trust authority intermediate.
type PKI struct {
	RootKey, InterKey *ecdsa.PrivateKey
	Root, Inter       *x509.Certificate
	SVIDKey           *ecdsa.PrivateKey // stands in for the orchestrator's SVID key
}

// New creates a PKI valid from an hour ago for a year.
func New(t testing.TB) *PKI {
	t.Helper()
	p := &PKI{RootKey: key(t), InterKey: key(t), SVIDKey: key(t)}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"Mandate"}, CommonName: "Test Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SignatureAlgorithm: x509.ECDSAWithSHA256}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &p.RootKey.PublicKey, p.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	p.Root, _ = x509.ParseCertificate(der)
	inter := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{Organization: []string{"Mandate"}, CommonName: "Test Trust Authority"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(300 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SignatureAlgorithm: x509.ECDSAWithSHA256}
	der, err = x509.CreateCertificate(rand.Reader, inter, p.Root, &p.InterKey.PublicKey, p.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	p.Inter, _ = x509.ParseCertificate(der)
	return p
}

// BundlePEM returns root and intermediate as PEM.
func (p *PKI) BundlePEM() []byte {
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Root.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Inter.Raw})...)
}

func key(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
