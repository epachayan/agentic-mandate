package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel"

	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/delegation"
	"github.com/epachayan/agentic-mandate/libs/go/problem"
	"github.com/epachayan/agentic-mandate/libs/go/spiffetls"
	"github.com/epachayan/agentic-mandate/libs/go/telemetry"
	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/ca"
	"github.com/epachayan/agentic-mandate/trust/internal/config"
	"github.com/epachayan/agentic-mandate/trust/internal/events"
	"github.com/epachayan/agentic-mandate/trust/internal/httpapi"
	"github.com/epachayan/agentic-mandate/trust/internal/keys"
	"github.com/epachayan/agentic-mandate/trust/internal/revoke"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

// shutdownTimeout bounds the graceful shutdown of both listeners.
const shutdownTimeout = 20 * time.Second

// serve runs the trust authority until ctx ends or a listener fails.
func serve(ctx context.Context) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	shutdownTelemetry, err := telemetry.Setup(ctx, "trust-authority", version)
	if err != nil {
		return err
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()

	pki, err := loadPKI(cfg)
	if err != nil {
		return err
	}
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

	srv := buildServer(cfg, pki, st, nc)
	health := &http.Server{Addr: cfg.HealthAddr, Handler: srv.Health(), ReadHeaderTimeout: 5 * time.Second}
	internal := &http.Server{Addr: cfg.InternalAddr, Handler: withRecover(srv.Internal()),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
	serveInternal, closeSVID, err := internalListener(ctx, cfg, internal)
	if err != nil {
		return err
	}
	defer closeSVID()

	bg, cancelBG := context.WithCancel(ctx)
	defer cancelBG()
	go buildRelay(st, js).Run(bg)
	slog.Info("trust authority started", "version", version, "health", cfg.HealthAddr, "internal", cfg.InternalAddr,
		"intermediate", delegation.SerialHex(pki.authority.Intermediate.SerialNumber))
	if err := runUntilDone(ctx, health.ListenAndServe, serveInternal); err != nil {
		return err
	}
	cancelBG()
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return errors.Join(health.Shutdown(sctx), internal.Shutdown(sctx))
}

// trustMaterial is what the authority signs with and what it verifies against.
type trustMaterial struct {
	bundlePEM     []byte
	roots         []*x509.Certificate
	intermediates []*x509.Certificate
	authority     *ca.Authority
	listKey       *keys.JWSKey // signs revocation lists and checkpoints
}

// loadPKI reads the trust bundle, the authority's intermediate and its key, and the list signing key.
func loadPKI(cfg *config.Config) (trustMaterial, error) {
	var tm trustMaterial
	var err error
	if tm.bundlePEM, err = os.ReadFile(cfg.TrustBundleFile); err != nil {
		return tm, fmt.Errorf("trust bundle: %w", err)
	}
	if tm.roots, tm.intermediates, err = delegation.SplitBundle(tm.bundlePEM); err != nil {
		return tm, err
	}
	interPEM, err := os.ReadFile(cfg.IntermediateCertFile)
	if err != nil {
		return tm, err
	}
	_, interList, err := delegation.SplitBundle(append(append([]byte{}, tm.bundlePEM...), interPEM...))
	if err != nil || len(interList) == 0 {
		return tm, errors.New("intermediate certificate must be a CA certificate under the bundle root")
	}
	signer, err := ca.LoadFileSigner(cfg.IntermediateKeyFile)
	if err != nil {
		return tm, err
	}
	if tm.authority, err = ca.New(interList[len(interList)-1], signer); err != nil {
		return tm, err
	}
	rawKey, err := os.ReadFile(cfg.SigningKeyFile)
	if err != nil {
		return tm, err
	}
	tm.listKey, err = keys.ParsePEM(rawKey, "")
	return tm, err
}

// connectNATS connects to the broker and makes sure the shared stream exists.
func connectNATS(ctx context.Context, cfg *config.Config) (*nats.Conn, jetstream.JetStream, error) {
	opts := []nats.Option{nats.Name("trust-authority"), nats.MaxReconnects(-1), nats.ReconnectWait(time.Second)}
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

// buildServer wires the HTTP server over the store, the PKI and the broker connection.
func buildServer(cfg *config.Config, pki trustMaterial, st *store.Postgres, nc *nats.Conn) *httpapi.Server {
	return &httpapi.Server{
		Store: st, CA: pki.authority, Policy: cfg.Policy,
		Revoker:     &revoke.Service{Store: st, Key: pki.listKey, Issuer: cfg.ListIssuer},
		Checkpoints: &audit.Checkpointer{Log: st, Key: pki.listKey, Issuer: cfg.ListIssuer},
		Validator: auth.NewValidator(auth.Config{Issuer: cfg.Issuer, Audience: cfg.Audience, JWKSURL: cfg.JWKSURL,
			AllowedAgents: cfg.AllowedAgents}),
		Issuers: cfg.IssuerIDs, Operators: cfg.OperatorIDs, Monitors: cfg.MonitorIDs, Roots: pki.roots, Intermediates: pki.intermediates,
		BundlePEM: pki.bundlePEM, JWKS: pki.listKey.JWKS(), RatePerMinute: cfg.RatePerMinute,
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

// buildRelay moves committed outbox rows (revocation events) to JetStream.
func buildRelay(st *store.Postgres, js jetstream.JetStream) *events.Relay {
	meter := otel.Meter("mandate/trust")
	published, _ := meter.Int64Counter("mandate.outbox.published")
	failed, _ := meter.Int64Counter("mandate.outbox.failed")
	return &events.Relay{Store: st, Publisher: events.JetStreamPublisher{JS: js}, Published: published, Failed: failed}
}

// internalListener configures SPIFFE mTLS on the internal server (plaintext only in insecure-dev)
// and returns how to start it and how to release the SVID source.
func internalListener(ctx context.Context, cfg *config.Config, internal *http.Server) (listen func() error, closeSource func(), err error) {
	if cfg.SVIDMode == "insecure-dev" {
		slog.Warn("internal listener WITHOUT mTLS (dev only); every peer-checked call will be refused")
		return internal.ListenAndServe, func() {}, nil
	}
	src, err := spiffetls.Open(ctx, cfg.SVIDMode, cfg.SVIDSocket, cfg.SVIDCert, cfg.SVIDKey, cfg.SVIDBundle, cfg.TrustDomain)
	if err != nil {
		return nil, nil, fmt.Errorf("svid source: %w", err)
	}
	tlsCfg, err := spiffetls.ServerConfig(src, cfg.AllowedCallers)
	if err != nil {
		_ = src.Close()
		return nil, nil, err
	}
	internal.TLSConfig = tlsCfg
	return func() error { return internal.ListenAndServeTLS("", "") }, func() { _ = src.Close() }, nil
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
