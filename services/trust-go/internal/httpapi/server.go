// Package httpapi exposes the trust authority (contracts/delegation.md section 7):
//
//   - internal listener (SPIFFE mTLS only): issue, renew, revoke, revocation list, checkpoint,
//     audit proofs, trust bundle and JWKS;
//   - health listener: /healthz and /readyz only.
//
// Who the caller is comes from two independent places: the mTLS peer (workload) and the access
// token (user subject and scopes). Nothing in a request body can choose either.
//
// Handlers are thin: they parse the request, call one use case (package issuance, revoke or
// audit) and map the result to HTTP. Files are grouped by resource: issuance_handlers.go,
// revocation_handlers.go, audit_handlers.go and wellknown.go; mutation.go holds the front half
// shared by every mutating call (peer, principal, idempotency) and json.go the encoding helpers.
package httpapi

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"

	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/problem"
	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/ca"
	"github.com/epachayan/agentic-mandate/trust/internal/issuance"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/ratelimit"
	"github.com/epachayan/agentic-mandate/trust/internal/revoke"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

// Scopes the API checks.
const (
	ScopeIssue     = "delegations:issue"
	ScopeRevoke    = "delegations:revoke"
	ScopeRevokeAny = "delegations:revoke_any"
)

// Readiness reports whether a dependency is usable.
type Readiness func(ctx context.Context) error

// PeerFunc returns the mTLS peer's SPIFFE ID and public key.
type PeerFunc func(r *http.Request) (string, crypto.PublicKey, error)

// Server holds the handlers' dependencies. Fields are set once before Internal or Health is called.
type Server struct {
	Store         store.Store
	CA            *ca.Authority
	Policy        policy.Config
	Revoker       *revoke.Service
	Checkpoints   *audit.Checkpointer
	Validator     *auth.Validator
	Issuers       []string // SPIFFE IDs that may issue and renew
	Operators     []string // SPIFFE IDs that may use delegations:revoke_any
	Monitors      []string // SPIFFE IDs that may only read what a log monitor needs (ADR D37)
	Roots         []*x509.Certificate
	Intermediates []*x509.Certificate
	BundlePEM     []byte
	JWKS          jose.JSONWebKeySet
	Peer          PeerFunc         // nil: TLSPeer
	Now           func() time.Time // nil: time.Now
	RatePerMinute int              // certificate requests per workload and per user; zero: the default
	Ready         []Readiness

	limitsOnce sync.Once
	limits     *ratelimit.Limiter
}

// TLSPeer reads the peer from the verified mTLS connection.
func TLSPeer(r *http.Request) (string, crypto.PublicKey, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", nil, errors.New("no client certificate")
	}
	leaf := r.TLS.PeerCertificates[0]
	id, err := x509svid.IDFromCert(leaf)
	if err != nil {
		return "", nil, err
	}
	return id.String(), leaf.PublicKey, nil
}

// Internal returns the handler for the mTLS listener.
func (s *Server) Internal() http.Handler {
	mux := http.NewServeMux()
	v := s.Validator
	mux.Handle("POST /v1/agents", v.Middleware(ScopeIssue, problem.Write)(http.HandlerFunc(s.issue)))
	mux.Handle("POST /v1/agents/{op}", v.Middleware(ScopeIssue, problem.Write)(http.HandlerFunc(s.renew)))
	mux.Handle("POST /v1/revocations", v.Middleware("", problem.Write)(http.HandlerFunc(s.revoke)))
	mux.HandleFunc("GET /v1/revocations", s.revocationList)
	mux.HandleFunc("GET /v1/audit/checkpoint", s.checkpoint)
	mux.HandleFunc("GET /v1/audit/proof", s.auditProof)
	mux.HandleFunc("GET /v1/audit/inclusion", s.auditInclusion)
	mux.HandleFunc("GET /v1/audit/consistency", s.auditConsistency)
	mux.HandleFunc("GET /.well-known/trust-bundle.pem", s.trustBundle)
	mux.HandleFunc("GET /.well-known/jwks.json", s.jwks)
	return s.confineMonitors(mux)
}

// Health returns the handler for the health listener.
func (s *Server) Health() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", s.ready)
	return mux
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	for _, check := range s.Ready {
		if err := check(ctx); err != nil {
			problem.Write(w, r, http.StatusServiceUnavailable, "not_ready", err.Error())
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) peer(r *http.Request) (string, crypto.PublicKey, error) {
	if s.Peer != nil {
		return s.Peer(r)
	}
	return TLSPeer(r)
}

// requirePeer writes 403 peer_unknown and returns false when the request has no SPIFFE peer.
func (s *Server) requirePeer(w http.ResponseWriter, r *http.Request) bool {
	if _, _, err := s.peer(r); err != nil {
		problem.Write(w, r, http.StatusForbidden, "peer_unknown", "no SPIFFE peer")
		return false
	}
	return true
}

// issuance returns the issuance use cases over the server's current dependencies. The rate limiter
// is created once and shared by every request.
func (s *Server) issuance() *issuance.Service {
	s.limitsOnce.Do(func() { s.limits = ratelimit.New(s.RatePerMinute) })
	return &issuance.Service{Store: s.Store, Authority: s.CA, Policy: s.Policy, Roots: s.Roots,
		Intermediates: s.Intermediates, Limits: s.limits, Now: s.now}
}
