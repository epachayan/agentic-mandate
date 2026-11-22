package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"

	"go.opentelemetry.io/otel/metric"

	"github.com/epachayan/agentic-mandate/gateway/internal/config"
	"github.com/epachayan/agentic-mandate/gateway/internal/httpapi"
	"github.com/epachayan/agentic-mandate/gateway/internal/revocation"
	"github.com/epachayan/agentic-mandate/libs/go/delegation"
	"github.com/epachayan/agentic-mandate/libs/go/spiffetls"
)

// delegationGate builds the gate for DELEGATION_MODE (contracts/delegation.md section 11): the trust
// bundle, and a revocation cache that fetches the signed list over mTLS from the trust authority.
// off returns a nil gate; observe or enforce without a bundle or list URL (allowed in dev only)
// returns a gate that refuses as "unconfigured" in enforce and only logs in observe.
func delegationGate(d config.Delegation, src spiffetls.Source, verifications metric.Int64Counter) (*httpapi.DelegationGate, *revocation.Cache, error) {
	mode, err := httpapi.ParseDelegationMode(d.Mode)
	if err != nil || mode == httpapi.DelegationOff {
		return nil, nil, err
	}
	gate := &httpapi.DelegationGate{Mode: mode, MaxStaleness: d.MaxStaleness, Now: time.Now, Verifications: verifications}
	if d.TrustBundleFile == "" || d.RevocationURL == "" {
		slog.Warn("delegation has no trust bundle or revocation list (dev only): every delegation counts as unconfigured", "mode", mode)
		return gate, nil, nil
	}
	pemBytes, err := os.ReadFile(d.TrustBundleFile)
	if err != nil {
		return nil, nil, fmt.Errorf("DELEGATION_TRUST_BUNDLE_FILE: %w", err)
	}
	if gate.Roots, gate.Intermediates, err = delegation.SplitBundle(pemBytes); err != nil {
		return nil, nil, fmt.Errorf("DELEGATION_TRUST_BUNDLE_FILE: %w", err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if src != nil {
		if transport.TLSClientConfig, err = spiffetls.ClientConfig(src, d.TrustAuthorityIDs); err != nil {
			return nil, nil, err
		}
	}
	jwksURL := d.JWKSURL
	if jwksURL == "" {
		base, err := url.Parse(d.RevocationURL)
		if err != nil {
			return nil, nil, fmt.Errorf("DELEGATION_REVOCATION_URL: %w", err)
		}
		jwksURL = base.ResolveReference(&url.URL{Path: "/.well-known/jwks.json"}).String()
	}
	cache := revocation.New(&http.Client{Timeout: 5 * time.Second, Transport: transport}, d.RevocationURL, jwksURL, d.JWKSFile, d.TrustIssuer)
	gate.Revocations = cache
	return gate, cache, nil
}
