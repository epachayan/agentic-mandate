package spiffetls

import (
	"context"
	"crypto/tls"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

// TestClientTrustsOnlyTheAllowedServer: the client used for the revocation list presents its SVID
// and refuses a server whose SPIFFE ID is not the trust authority's.
func TestClientTrustsOnlyTheAllowedServer(t *testing.T) {
	p := newPKI(t)
	bundle := filepath.Join(p.dir, "bundle.pem")
	open := func(name, id string) Source {
		cert, key, _ := p.svid(t, name, id)
		src, err := Open(context.Background(), "files", "", cert, key, bundle, "mandate.internal")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = src.Close() })
		return src
	}
	gw := open("gw", "spiffe://mandate.internal/ns/mandate/sa/gateway")
	server := func(id string) string {
		cfg, err := ServerConfig(open("srv-"+filepath.Base(id), id), []string{"spiffe://mandate.internal/ns/mandate/sa/gateway"})
		if err != nil {
			t.Fatal(err)
		}
		// a plain TLS listener: httptest's StartTLS would put its own certificate in front of the SVID
		ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), ReadHeaderTimeout: time.Second}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return "https://" + ln.Addr().String()
	}
	cfg, err := ClientConfig(gw, []string{"spiffe://mandate.internal/ns/mandate/sa/trust-authority"})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
	resp, err := client.Get(server("spiffe://mandate.internal/ns/mandate/sa/trust-authority"))
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("trust authority refused: %v", err)
	}
	_ = resp.Body.Close()
	if resp, err := client.Get(server("spiffe://mandate.internal/ns/mandate/sa/orchestrator")); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a server with another SPIFFE ID was trusted")
	}
	if _, err := ClientConfig(gw, nil); err == nil {
		t.Fatal("empty allow-list accepted")
	}
}
