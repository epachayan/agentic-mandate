package httpapi

import (
	"context"
	"crypto/x509"
	"fmt"
	"github.com/epachayan/agentic-mandate/libs/go/problem"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/delegation"
)

// DelegationMode is DELEGATION_MODE (ADR D22); the environment variable is the only source.
type DelegationMode string

// Delegation modes: off (no check), observe (check and log), enforce (refuse on failure).
const (
	DelegationOff     DelegationMode = "off"
	DelegationObserve DelegationMode = "observe"
	DelegationEnforce DelegationMode = "enforce"
)

// ParseDelegationMode reads DELEGATION_MODE. Empty means observe here; production refuses an unset
// mode before this is called (config.Load).
func ParseDelegationMode(v string) (DelegationMode, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off":
		return DelegationOff, nil
	case "", "observe":
		return DelegationObserve, nil
	case "enforce":
		return DelegationEnforce, nil
	}
	return "", fmt.Errorf("DELEGATION_MODE must be off, observe or enforce, not %q", v)
}

// Revocations is the revocation cache as the gate sees it.
type Revocations interface {
	Snapshot() delegation.Revocation
}

// DelegationGate verifies the Mandate-Delegation header on the routes that act for a run
// (contracts/delegation.md section 5): the route's scope, the mTLS peer and the token subject.
// off: nothing. observe: verify, log and count, never reject. enforce: reject with 403 before the
// handler runs. A nil gate is off.
type DelegationGate struct {
	Mode          DelegationMode
	Roots         []*x509.Certificate
	Intermediates []*x509.Certificate
	Revocations   Revocations
	MaxStaleness  time.Duration
	Now           func() time.Time
	// Peer returns the caller's SPIFFE ID; nil reads the verified mTLS client certificate.
	Peer          func(*http.Request) string
	Verifications metric.Int64Counter
}

type delegationKey struct{}

// DelegationFromContext returns the verified delegation of the request, if any.
func DelegationFromContext(ctx context.Context) (delegation.Result, bool) {
	r, ok := ctx.Value(delegationKey{}).(delegation.Result)
	return r, ok
}

// PeerSPIFFEID is the URI SAN of the verified client certificate (empty without mTLS).
func PeerSPIFFEID(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	for _, u := range r.TLS.PeerCertificates[0].URIs {
		if u.Scheme == "spiffe" {
			return u.String()
		}
	}
	return ""
}

// Middleware wraps a handler that already sits behind the token middleware.
func (g *DelegationGate) Middleware(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if g == nil || g.Mode == DelegationOff {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			res, rejectType, detail := g.check(r, scope)
			if rejectType == "" {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), delegationKey{}, res)))
				return
			}
			if g.Mode == DelegationEnforce {
				slog.WarnContext(r.Context(), "delegation rejected", "rule", res.Rule, "reason", detail, "mode", g.Mode, "scope", scope, "path", r.URL.Path)
				problem.Write(w, r, http.StatusForbidden, rejectType, "the delegation does not authorise this call ("+detail+")")
				return
			}
			slog.WarnContext(r.Context(), "delegation would be rejected", "rule", res.Rule, "reason", detail, "mode", g.Mode, "scope", scope, "path", r.URL.Path)
			next.ServeHTTP(w, r)
		})
	}
}

func (g *DelegationGate) check(r *http.Request, scope string) (delegation.Result, string, string) {
	header := r.Header.Get(delegation.HeaderName)
	if header == "" {
		g.count(r.Context(), "missing")
		return delegation.Result{}, "delegation_missing", "missing"
	}
	if len(g.Roots) == 0 || g.Revocations == nil {
		g.count(r.Context(), "unconfigured")
		return delegation.Result{}, "delegation_invalid", "unconfigured"
	}
	p, ok := auth.FromContext(r.Context())
	if !ok { // the token middleware always runs first; without it nothing binds the subject
		g.count(r.Context(), "unconfigured")
		return delegation.Result{}, "delegation_invalid", "no principal"
	}
	peer := g.Peer
	if peer == nil {
		peer = PeerSPIFFEID
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	staleness := g.MaxStaleness
	if staleness == 0 {
		staleness = 30 * time.Second
	}
	res := delegation.Verify(delegation.Input{Header: header, Roots: g.Roots, Intermediate: g.Intermediates, Now: now(),
		Revocation: g.Revocations.Snapshot(), MaxStaleness: staleness, PeerID: peer(r), TokenSub: p.Subject,
		Request: delegation.Request{Scope: scope}})
	g.count(r.Context(), res.Reason)
	if res.OK {
		return res, "", ""
	}
	if res.Reason == delegation.Revoked || res.Reason == delegation.RevocationStale {
		return res, "delegation_revoked", res.Reason
	}
	return res, "delegation_invalid", res.Reason
}

func (g *DelegationGate) count(ctx context.Context, reason string) {
	if g.Verifications != nil {
		g.Verifications.Add(ctx, 1, metric.WithAttributes(attribute.String("mode", string(g.Mode)), attribute.String("reason", reason)))
	}
}
