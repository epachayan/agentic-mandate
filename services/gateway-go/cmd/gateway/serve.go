package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/oauth2"

	"github.com/epachayan/agentic-mandate/gateway/internal/approval"
	"github.com/epachayan/agentic-mandate/gateway/internal/config"
	"github.com/epachayan/agentic-mandate/gateway/internal/events"
	"github.com/epachayan/agentic-mandate/gateway/internal/httpapi"
	"github.com/epachayan/agentic-mandate/gateway/internal/keys"
	"github.com/epachayan/agentic-mandate/gateway/internal/mail"
	"github.com/epachayan/agentic-mandate/gateway/internal/revocation"
	"github.com/epachayan/agentic-mandate/gateway/internal/store"
	"github.com/epachayan/agentic-mandate/gateway/internal/whatsapp"
	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/problem"
	"github.com/epachayan/agentic-mandate/libs/go/spiffetls"
	"github.com/epachayan/agentic-mandate/libs/go/telemetry"
)

// Background job intervals and the graceful shutdown bound.
const (
	expirySweepEvery = 30 * time.Second
	expiryBatch      = 200
	purgeEvery       = time.Hour
	shutdownTimeout  = 20 * time.Second
	// revocationReplay: on start-up, revocation events from this long ago are read again; they
	// only add, so the overlap is harmless (CXR-20).
	revocationReplay = 2 * time.Minute
)

// serve runs the gateway until ctx ends or a listener fails.
func serve(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	shutdownTelemetry, err := telemetry.Setup(ctx, "gateway", version)
	if err != nil {
		return err
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()
	meter := otel.Meter("mandate/gateway")

	st, err := store.OpenPostgres(ctx, cfg.DatabaseURL, cfg.DBMaxConns)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}
	nc, js, err := connectNATS(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = nc.Drain() }()

	svc, err := buildServices(cfg, st, meter)
	if err != nil {
		return err
	}
	srv := buildServer(cfg, svc, st, nc, meter)

	var src spiffetls.Source // the SVID source; nil only in insecure-dev
	if cfg.SVIDMode != "insecure-dev" {
		if src, err = spiffetls.Open(ctx, cfg.SVIDMode, cfg.SVIDSocket, cfg.SVIDCert, cfg.SVIDKey, cfg.SVIDBundle, cfg.TrustDomain); err != nil {
			return fmt.Errorf("svid source: %w", err)
		}
		defer func() { _ = src.Close() }()
	}
	verifications, _ := meter.Int64Counter("mandate.delegation.verifications")
	gate, revocations, err := delegationGate(cfg.Delegation, src, verifications)
	if err != nil {
		return err
	}
	srv.Delegation = gate

	public := &http.Server{Addr: cfg.PublicAddr, Handler: otelhttp.NewHandler(withRecover(srv.Public()), "public"),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	internal := &http.Server{Addr: cfg.InternalAddr, Handler: otelhttp.NewHandler(withRecover(srv.Internal()), "internal"),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
	serveInternal, err := internalListener(cfg, src, internal)
	if err != nil {
		return err
	}

	bg, cancelBG := context.WithCancel(ctx)
	defer cancelBG()
	startBackground(bg, cfg, st, js, svc.approvals, revocations, meter)
	slog.Info("gateway started", "version", version, "public", cfg.PublicAddr, "internal", cfg.InternalAddr, "delegation_mode", cfg.Delegation.Mode)
	if err := runUntilDone(ctx, public.ListenAndServe, serveInternal); err != nil {
		return err
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	cancelBG()
	return errors.Join(public.Shutdown(sctx), internal.Shutdown(sctx))
}

// connectNATS connects to the broker and makes sure the shared stream exists.
func connectNATS(ctx context.Context, cfg config.Config) (*nats.Conn, jetstream.JetStream, error) {
	opts := []nats.Option{nats.Name("gateway"), nats.MaxReconnects(-1), nats.ReconnectWait(time.Second)}
	if cfg.NATSCreds != "" {
		opts = append(opts, nats.UserCredentials(cfg.NATSCreds))
	}
	nc, err := nats.Connect(cfg.NATSURL, opts...)
	if err != nil {
		return nil, nil, err
	}
	js, err := jetstream.New(nc)
	if err == nil {
		if err = events.EnsureStream(ctx, js, cfg.NATSReplicas); err != nil {
			err = fmt.Errorf("ensure stream: %w", err)
		}
	}
	if err != nil {
		_ = nc.Drain()
		return nil, nil, err
	}
	return nc, js, nil
}

// services are the gateway's use cases and outbound adapters.
type services struct {
	signing   keys.SigningKey
	sender    whatsapp.Sender
	approvals *approval.Service
	gmail     *mail.Gmail
	smtp      mail.SMTP
}

// buildServices wires WhatsApp, approvals, Gmail and SMTP over the store and the keys.
func buildServices(cfg config.Config, st *store.Postgres, meter metric.Meter) (services, error) {
	signing, err := keys.ParseSigningKeyPEM(cfg.SigningKeyPEM, cfg.SigningKeyID)
	if err != nil {
		return services{}, err
	}
	keyring, err := keys.NewKeyring(cfg.KEKs, cfg.KEKActive)
	if err != nil {
		return services{}, err
	}
	waClient := whatsapp.NewClient(cfg.WABaseURL, cfg.WAAPIVersion, cfg.WAPhoneNumberID, cfg.WAToken, cfg.WAPerSecond)
	waClient.HTTP = &http.Client{Timeout: 10 * time.Second, Transport: otelhttp.NewTransport(http.DefaultTransport)}
	sender := whatsapp.Sender{API: waClient, Windows: st, Now: time.Now, Templates: whatsapp.Templates{
		Language: cfg.WATemplateLang, Notification: cfg.WATplNotify, Approval: cfg.WATplApproval, LinkAccount: cfg.WATplLink}}

	decisions, _ := meter.Int64Counter("mandate.approvals.decided")
	foreign, _ := meter.Int64Counter("mandate.approvals.foreign_reply")
	approvals := &approval.Service{Store: st, WhatsApp: sender, Key: signing, Issuer: cfg.AssertionIss, Audience: cfg.AssertionAud,
		AssertionTTL: 15 * time.Minute, DefaultTTL: cfg.ApprovalTTL, MaxTTL: cfg.ApprovalMaxTTL, Now: time.Now,
		Decisions: decisions, ForeignReply: foreign}

	outHTTP := &http.Client{Timeout: 15 * time.Second, Transport: otelhttp.NewTransport(http.DefaultTransport)}
	gmail := &mail.Gmail{
		OAuth: oauth2.Config{ClientID: cfg.GoogleClientID, ClientSecret: cfg.GoogleClientSecret, RedirectURL: cfg.GoogleRedirectURL,
			Scopes: []string{mail.ScopeGmailReadonly}, Endpoint: oauth2.Endpoint{AuthURL: cfg.GoogleAuthURL, TokenURL: cfg.GoogleTokenURL}},
		APIBase: cfg.GmailAPIBase, Store: st, Keyring: keyring, HTTP: outHTTP, Now: time.Now,
	}
	smtp := mail.SMTP{Addr: cfg.SMTPAddr, Username: cfg.SMTPUser, Password: cfg.SMTPPass, From: cfg.SMTPFrom, AllowPlaintext: cfg.SMTPAllowPlaintext}
	return services{signing: signing, sender: sender, approvals: approvals, gmail: gmail, smtp: smtp}, nil
}

// buildServer wires the HTTP server; the delegation gate is set by the caller once the SVID source
// is open.
func buildServer(cfg config.Config, svc services, st *store.Postgres, nc *nats.Conn, meter metric.Meter) *httpapi.Server {
	webhookMsgs, _ := meter.Int64Counter("mandate.webhook.messages")
	webhookRejected, _ := meter.Int64Counter("mandate.webhook.rejected_signatures")
	return &httpapi.Server{
		Store: st, Approvals: svc.approvals, Gmail: svc.gmail, Mailer: svc.smtp, WhatsApp: svc.sender,
		Validator: auth.NewValidator(auth.Config{Issuer: cfg.Issuer, Audience: cfg.Audience, JWKSURL: cfg.JWKSURL, AllowedAgents: cfg.AllowedAgents}),
		AppSecret: cfg.WAAppSecret, VerifyToken: cfg.WAVerifyToken, PhoneNumberID: cfg.WAPhoneNumberID,
		LinkBaseURL: cfg.LinkBaseURL, JWKS: keys.JWKS(svc.signing), Now: time.Now,
		WebhookMessages: webhookMsgs, WebhookRejected: webhookRejected,
		Ready: []httpapi.Readiness{st.Ping, natsReady(nc)},
	}
}

// natsReady reports the broker connection as a readiness check.
func natsReady(nc *nats.Conn) httpapi.Readiness {
	return func(context.Context) error {
		if nc.Status() != nats.CONNECTED {
			return errors.New("nats " + nc.Status().String())
		}
		return nil
	}
}

// internalListener configures SPIFFE mTLS on the internal server (plaintext only in insecure-dev).
func internalListener(cfg config.Config, src spiffetls.Source, internal *http.Server) (func() error, error) {
	if cfg.SVIDMode == "insecure-dev" {
		slog.Warn("internal listener WITHOUT mTLS (dev only)")
		return internal.ListenAndServe, nil
	}
	tlsCfg, err := spiffetls.ServerConfig(src, cfg.AllowedCallers)
	if err != nil {
		return nil, err
	}
	internal.TLSConfig = tlsCfg
	return func() error { return internal.ListenAndServeTLS("", "") }, nil
}

// startBackground starts the outbox relay, the revocation list refresh and consumer, the approval
// expiry sweep and the retention purge. They stop when ctx ends.
func startBackground(ctx context.Context, cfg config.Config, st *store.Postgres, js jetstream.JetStream,
	approvals *approval.Service, revocations *revocation.Cache, meter metric.Meter) {
	published, _ := meter.Int64Counter("mandate.outbox.published")
	failed, _ := meter.Int64Counter("mandate.outbox.failed")
	relay := &events.Relay{Store: st, Publisher: events.JetStreamPublisher{JS: js}, Published: published, Failed: failed}
	go relay.Run(ctx)
	if revocations != nil {
		go revocations.Run(ctx, cfg.Delegation.Refresh)
		go revocation.Consume(ctx, js, revocations, time.Now().Add(-revocationReplay))
	}
	go every(ctx, expirySweepEvery, func(ctx context.Context) {
		if n, err := approvals.ExpireDue(ctx, expiryBatch); err != nil {
			slog.WarnContext(ctx, "expiry sweep", "err", err)
		} else if n > 0 {
			slog.InfoContext(ctx, "approvals expired", "count", n)
		}
	})
	go every(ctx, purgeEvery, func(ctx context.Context) {
		if err := st.Purge(ctx, time.Now().Add(-cfg.Retention)); err != nil {
			slog.WarnContext(ctx, "purge", "err", err)
		}
	})
}

// runUntilDone starts every listener and returns when ctx ends (nil) or one listener fails (its
// error, unless the listener was closed).
func runUntilDone(ctx context.Context, listeners ...func() error) error {
	errc := make(chan error, len(listeners))
	for _, listen := range listeners {
		go func() { errc <- listen() }()
	}
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	slog.Info("shutting down")
	return nil
}

// every runs fn every d until ctx ends.
func every(ctx context.Context, d time.Duration, fn func(context.Context)) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn(ctx)
		}
	}
}

// withRecover turns a handler panic into a logged 500.
func withRecover(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				slog.ErrorContext(r.Context(), "panic", "value", v, "path", r.URL.Path)
				problem.Write(w, r, http.StatusInternalServerError, "internal", "internal error")
			}
		}()
		h.ServeHTTP(w, r)
	})
}
