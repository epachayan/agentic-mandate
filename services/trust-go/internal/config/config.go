// Package config loads the trust authority's settings from the environment. Secrets and key
// material are read from files (`*_FILE`), as in the other services.
package config

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/prodconfig"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
)

// Config is the full trust authority configuration.
type Config struct {
	Env          string // production | staging | dev
	HealthAddr   string
	InternalAddr string

	DatabaseURL  string
	DBMaxConns   int32
	NATSURL      string
	NATSCreds    string
	NATSReplicas int

	Issuer        string // OIDC issuer (Keycloak realm)
	JWKSURL       string
	Audience      string
	AllowedAgents []string

	SVIDMode, SVIDSocket, SVIDCert, SVIDKey, SVIDBundle, TrustDomain string
	AllowedCallers                                                   []string // handshake allow-list
	IssuerIDs                                                        []string // may issue and renew
	OperatorIDs                                                      []string // may use delegations:revoke_any
	MonitorIDs                                                       []string // may only read signed tree heads and consistency proofs

	IntermediateCertFile string
	IntermediateKeyFile  string
	TrustBundleFile      string // root + intermediates, published at /.well-known/trust-bundle.pem
	SigningKeyFile       string // JWS key for revocation lists and checkpoints
	ListIssuer           string

	Policy        policy.Config
	RatePerMinute int
}

// Load reads and validates the environment.
func Load() (*Config, error) {
	c := &Config{
		Env: env("TRUST_ENV", "production"), HealthAddr: env("HEALTH_ADDR", ":8080"), InternalAddr: env("INTERNAL_ADDR", ":8443"),
		DatabaseURL: secret("DATABASE_URL"), DBMaxConns: int32(intEnv("DB_MAX_CONNS", 10)),
		NATSURL: env("NATS_URL", "nats://nats:4222"), NATSCreds: os.Getenv("NATS_CREDS_FILE"), NATSReplicas: intEnv("NATS_REPLICAS", 1),
		Issuer: os.Getenv("OIDC_ISSUER"), JWKSURL: os.Getenv("OIDC_JWKS_URL"), Audience: env("OIDC_AUDIENCE", "trust-authority"),
		AllowedAgents: list(env("ALLOWED_AGENTS", "mandate-agent,mandate-operator")),
		SVIDMode:      env("SVID_MODE", "workload-api"), SVIDSocket: os.Getenv("SPIFFE_ENDPOINT_SOCKET"),
		SVIDCert: os.Getenv("SVID_CERT_FILE"), SVIDKey: os.Getenv("SVID_KEY_FILE"), SVIDBundle: os.Getenv("SVID_BUNDLE_FILE"),
		TrustDomain:    env("TRUST_DOMAIN", "mandate.internal"),
		AllowedCallers: list(os.Getenv("ALLOWED_CALLERS")), IssuerIDs: list(os.Getenv("ISSUER_IDS")), OperatorIDs: list(os.Getenv("OPERATOR_IDS")),
		MonitorIDs:           list(os.Getenv("MONITOR_IDS")),
		IntermediateCertFile: os.Getenv("INTERMEDIATE_CERT_FILE"), IntermediateKeyFile: os.Getenv("INTERMEDIATE_KEY_FILE"),
		TrustBundleFile: os.Getenv("TRUST_BUNDLE_FILE"), SigningKeyFile: os.Getenv("SIGNING_KEY_FILE"),
		ListIssuer:    env("LIST_ISSUER", "https://trust-authority.mandate.internal"),
		RatePerMinute: intEnv("RATE_PER_MINUTE", 120),
	}
	p := policy.Default()
	var err error
	if p.WorkloadScopes, err = workloadScopes(os.Getenv("WORKLOAD_SCOPES")); err != nil {
		return nil, err
	}
	p.RunTTL = durEnv("RUN_TTL", p.RunTTL)
	p.RunTTLMax = durEnv("RUN_TTL_MAX", p.RunTTLMax)
	p.PaymentTTL = durEnv("PAYMENT_TTL", p.PaymentTTL)
	p.PaymentTTLMax = durEnv("PAYMENT_TTL_MAX", p.PaymentTTLMax)
	if v := os.Getenv("CURRENCIES"); v != "" {
		p.Currencies = list(v)
	}
	if v := os.Getenv("AMOUNT_CAPS"); v != "" {
		if p.AmountCaps, err = caps(v); err != nil {
			return nil, err
		}
	}
	c.Policy = p
	return c, c.check()
}

// check refuses insecure or incomplete settings; production is strict (AGENTS.md invariant 6).
func (c *Config) check() error {
	var errs []error
	need := func(name, v string) {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	need("DATABASE_URL", c.DatabaseURL)
	need("OIDC_ISSUER", c.Issuer)
	need("OIDC_JWKS_URL", c.JWKSURL)
	need("INTERMEDIATE_CERT_FILE", c.IntermediateCertFile)
	need("INTERMEDIATE_KEY_FILE", c.IntermediateKeyFile)
	need("TRUST_BUNDLE_FILE", c.TrustBundleFile)
	need("SIGNING_KEY_FILE", c.SigningKeyFile)
	if len(c.IssuerIDs) == 0 {
		errs = append(errs, errors.New("ISSUER_IDS is required"))
	}
	for _, id := range c.MonitorIDs {
		if _, scoped := c.Policy.WorkloadScopes[id]; scoped || slices.Contains(c.IssuerIDs, id) || slices.Contains(c.OperatorIDs, id) {
			errs = append(errs, fmt.Errorf("MONITOR_IDS: %s must not also be an issuer, an operator or have WORKLOAD_SCOPES (ADR D37)", id))
		}
	}
	if len(c.Policy.WorkloadScopes) == 0 {
		errs = append(errs, errors.New("WORKLOAD_SCOPES is required"))
	}
	if c.Policy.RunTTL > c.Policy.RunTTLMax || c.Policy.PaymentTTL > c.Policy.PaymentTTLMax {
		errs = append(errs, errors.New("default TTLs must not exceed their maximums"))
	}
	switch c.SVIDMode {
	case "workload-api", "files", "insecure-dev":
	default:
		errs = append(errs, fmt.Errorf("SVID_MODE %q", c.SVIDMode))
	}
	if c.SVIDMode != "insecure-dev" && len(c.AllowedCallers) == 0 {
		errs = append(errs, errors.New("ALLOWED_CALLERS is required with mTLS"))
	}
	if err := prodconfig.Environment("TRUST_ENV", c.Env); err != nil {
		errs = append(errs, err) // R1: no silent fallback (ADR D33)
	} else if prodconfig.Strict(c.Env) {
		errs = append(errs, c.productionErrors()...)
	}
	return errors.Join(errs...)
}

// productionErrors refuses dev-only settings and plaintext transport in production and staging
// (AGENTS.md invariant 6, ADR D33).
func (c *Config) productionErrors() []error {
	var errs []error
	if c.SVIDMode == "insecure-dev" {
		errs = append(errs, fmt.Errorf("%s refuses SVID_MODE=insecure-dev", c.Env))
	}
	if prodconfig.HTTPS("OIDC_ISSUER", c.Issuer) != nil || prodconfig.HTTPS("OIDC_JWKS_URL", c.JWKSURL) != nil {
		errs = append(errs, fmt.Errorf("%s requires https OIDC_ISSUER and OIDC_JWKS_URL", c.Env))
	}
	for _, err := range []error{
		prodconfig.PostgresVerified("DATABASE_URL", c.DatabaseURL),
		prodconfig.NATSSecured("NATS_URL", c.NATSURL, "NATS_CREDS_FILE", c.NATSCreds),
	} {
		if err != nil {
			errs = append(errs, fmt.Errorf("%w (refused in %s)", err, c.Env))
		}
	}
	return errs
}

// workloadScopes parses "spiffe://a=s1 s2;spiffe://b=s3".
func workloadScopes(v string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, scopes, ok := strings.Cut(part, "=")
		if !ok || !strings.HasPrefix(id, "spiffe://") {
			return nil, fmt.Errorf("WORKLOAD_SCOPES entry %q: want spiffe://...=scope scope", part)
		}
		out[strings.TrimSpace(id)] = strings.Fields(scopes)
	}
	return out, nil
}

func caps(v string) (map[string]int64, error) {
	out := map[string]int64{}
	for _, part := range list(v) {
		cur, amt, ok := strings.Cut(part, "=")
		n, err := strconv.ParseInt(amt, 10, 64)
		if !ok || err != nil || n < 1 {
			return nil, fmt.Errorf("AMOUNT_CAPS entry %q: want CUR=minor", part)
		}
		out[cur] = n
	}
	return out, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// secret reads NAME_FILE if set, else NAME.
func secret(k string) string {
	if f := os.Getenv(k + "_FILE"); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return os.Getenv(k)
}

func intEnv(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func durEnv(k string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func list(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
