// Package httpapi exposes the gateway over two listeners:
//
//   - public  (behind the ingress): WhatsApp webhooks, the Google OAuth redirect, health probes;
//   - internal (SPIFFE mTLS only): the /v1 API the orchestrator calls with user-delegated tokens.
//
// Handlers are thin and grouped by resource: webhook_handlers.go (WhatsApp), approval_handlers.go,
// mail_handlers.go (Gmail and the Google connection), notification_handlers.go (notifications and
// link invites); delegation.go is the Mandate-Delegation gate on run routes and json.go the
// encoding helpers.
package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	"go.opentelemetry.io/otel/metric"

	"github.com/epachayan/agentic-mandate/gateway/internal/approval"
	"github.com/epachayan/agentic-mandate/gateway/internal/mail"
	"github.com/epachayan/agentic-mandate/gateway/internal/model"
	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/problem"
)

// Mailer sends email notifications.
type Mailer interface {
	Send(ctx context.Context, to, subject, body, idempotencyKey string) error
}

// WhatsAppOut is the outbound side used outside approvals.
type WhatsAppOut interface {
	Notify(ctx context.Context, to, text string) (string, error)
	LinkInvite(ctx context.Context, to, url string) (string, error)
}

// Readiness reports whether a dependency is usable.
type Readiness func(ctx context.Context) error

// Store is the persistence the handlers use directly: inbound dedupe and notification claims.
// Approvals and mail reach the store through their own services.
type Store interface {
	model.InboundStore
	model.NotificationStore
}

// Server holds the handlers' dependencies. Fields are set once before Public or Internal is called.
type Server struct {
	Store         Store
	Validator     *auth.Validator
	Approvals     *approval.Service
	Gmail         *mail.Gmail
	Mailer        Mailer
	WhatsApp      WhatsAppOut
	AppSecret     []byte
	VerifyToken   string
	PhoneNumberID string
	LinkBaseURL   string // invites may only point under this URL
	JWKS          jose.JSONWebKeySet
	Ready         []Readiness
	Now           func() time.Time
	// Delegation verifies Mandate-Delegation on the run routes (contracts/delegation.md); nil is off.
	Delegation *DelegationGate

	WebhookMessages metric.Int64Counter
	WebhookRejected metric.Int64Counter
}

// Public returns the handler for the ingress-facing listener.
func (s *Server) Public() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /webhooks/whatsapp", s.verifyWebhook)
	mux.HandleFunc("POST /webhooks/whatsapp", s.receiveWebhook)
	mux.HandleFunc("GET /oauth/google/callback", s.googleCallback)
	s.health(mux)
	return mux
}

// Internal returns the handler for the mTLS listener.
func (s *Server) Internal() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /v1/approvals", s.runRoute("approvals:request", s.createApproval))
	mux.Handle("GET /v1/mail/messages", s.runRoute("mail:read", s.searchMail))
	mux.Handle("GET /v1/mail/messages/{id}", s.runRoute("mail:read", s.getMail))
	mux.Handle("POST /v1/connections/google", s.runRoute("mail:read", s.connectGoogle))
	mux.Handle("POST /v1/notifications", s.runRoute("notify:send", s.notify))
	mux.Handle("POST /v1/system/link-invites", s.Validator.Middleware("channel:system", problem.Write)(http.HandlerFunc(s.linkInvite)))
	mux.HandleFunc("GET /.well-known/jwks.json", s.jwks)
	s.health(mux)
	return mux
}

// runRoute guards a route that acts for a run: the token scope, then the run's delegation for the
// same scope.
func (s *Server) runRoute(scope string, h http.HandlerFunc) http.Handler {
	return s.Validator.Middleware(scope, problem.Write)(s.Delegation.Middleware(scope)(h))
}

// jwks serves the key that signs approval decisions.
func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, s.JWKS)
}

func (s *Server) health(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", s.ready)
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
