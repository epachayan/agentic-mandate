package spiffetls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type pki struct {
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate
	dir    string
}

func newPKI(t *testing.T) *pki {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		URIs: []*url.URL{{Scheme: "spiffe", Host: "mandate.internal"}}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	p := &pki{caKey: k, caCert: c, dir: t.TempDir()}
	_ = os.WriteFile(filepath.Join(p.dir, "bundle.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	return p
}

func (p *pki) svid(t *testing.T, name, id string) (certFile, keyFile string, pair tls.Certificate) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(id)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &k.PublicKey, p.caKey)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	certFile, keyFile = filepath.Join(p.dir, name+".pem"), filepath.Join(p.dir, name+"-key.pem")
	_ = os.WriteFile(certFile, certPEM, 0o600)
	_ = os.WriteFile(keyFile, keyPEM, 0o600)
	pair, _ = tls.X509KeyPair(certPEM, keyPEM)
	return
}

func TestMTLSAuthorizesOnlyAllowedSPIFFEIDs(t *testing.T) {
	p := newPKI(t)
	cert, key, _ := p.svid(t, "gateway", "spiffe://mandate.internal/ns/mandate/sa/gateway")
	src, err := Open(context.Background(), "files", "", cert, key, filepath.Join(p.dir, "bundle.pem"), "mandate.internal")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	cfg, err := ServerConfig(src, []string{"spiffe://mandate.internal/ns/mandate/sa/orchestrator"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(p.caCert)
	client := func(pair *tls.Certificate) *http.Client {
		c := &tls.Config{RootCAs: roots, InsecureSkipVerify: true} // SPIFFE certs carry no DNS SAN; server identity is checked by URI in production clients
		if pair != nil {
			c.Certificates = []tls.Certificate{*pair}
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: c}, Timeout: 5 * time.Second}
	}
	_, _, orch := p.svid(t, "orch", "spiffe://mandate.internal/ns/mandate/sa/orchestrator")
	_, _, bank := p.svid(t, "bank", "spiffe://mandate.internal/ns/mandate/sa/bank-agent")

	resp, err := client(&orch).Get(srv.URL)
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("orchestrator refused: %v", err)
	}
	_ = resp.Body.Close()
	if resp, err := client(&bank).Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("bank-agent SVID accepted on gateway internal listener")
	}
	if resp, err := client(nil).Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("client without certificate accepted")
	}
	other := newPKI(t)
	_, _, foreign := other.svid(t, "x", "spiffe://mandate.internal/ns/mandate/sa/orchestrator")
	if resp, err := client(&foreign).Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("SVID from another CA accepted")
	}
}
