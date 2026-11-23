// Package config loads settings from the environment. Secrets may be given as NAME_FILE pointing
// at a mounted file (Kubernetes Secret / CSI secrets store); the file wins over NAME.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/prodconfig"
)

// Config is the full gateway configuration.
type Config struct {
	Env          string // production | staging | dev
	PublicAddr   string
	InternalAddr string

	DatabaseURL  string
	DBMaxConns   int32
	NATSURL      string
	NATSCreds    string // path to a NATS .creds file (decentralised JWT auth)
	NATSReplicas int

	Issuer        string
	Audience      string
	JWKSURL       string
	AllowedAgents []string

	SVIDMode          string // workload-api | files | insecure-dev
	SVIDSocket        string
	SVIDCert, SVIDKey string
	SVIDBundle        string
	TrustDomain       string
	AllowedCallers    []string // SPIFFE IDs allowed on the internal listener

	WAAppSecret     []byte
	WAVerifyToken   string
	WAToken         string
	WAPhoneNumberID string
	WABaseURL       string
	WAAPIVersion    string
	WAPerSecond     float64
	WATemplateLang  string
	WATplNotify     string
	WATplApproval   string
	WATplLink       string

	SigningKeyPEM []byte
	SigningKeyID  string
	AssertionIss  string
	AssertionAud  string

	KEKs      map[string][]byte
	KEKActive string

	GoogleClientID     string
	GoogleClientSecret string
	GoogleRedirectURL  string
	GoogleAuthURL      string
	GoogleTokenURL     string
	GmailAPIBase       string

	SMTPAddr, SMTPUser, SMTPPass, SMTPFrom string
	SMTPAllowPlaintext                     bool

	LinkBaseURL    string
	ApprovalTTL    time.Duration
	ApprovalMaxTTL time.Duration
	Retention      time.Duration

	Delegation Delegation
}

// Delegation holds the DELEGATION_* settings (contracts/delegation.md section 11); the names are
// the same in every service and DELEGATION_MODE is the only source of the mode (ADR D22).
type Delegation struct {
	Mode              string // off | observe | enforce
	ModeSet           bool   // false when DELEGATION_MODE was not set; refused outside dev (CXR-21)
	TrustBundleFile   string
	RevocationURL     string
	JWKSURL           string
	JWKSFile          string
	Refresh           time.Duration
	MaxStaleness      time.Duration
	TrustAuthorityIDs []string // SPIFFE IDs the revocation list may come from (mTLS)
	TrustIssuer       string   // the iss every revocation list must carry (CXR-05)
}

// DefaultTrustIssuer is the trust authority's default LIST_ISSUER.
const DefaultTrustIssuer = "https://trust-authority.mandate.internal"

type loader struct{ errs []error }

func (l *loader) str(name, def string) string {
	if path := os.Getenv(name + "_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			l.errs = append(l.errs, fmt.Errorf("%s_FILE: %w", name, err))
			return ""
		}
		return strings.TrimRight(string(b), "\r\n")
	}
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}

func (l *loader) req(name string) string {
	v := l.str(name, "")
	if v == "" {
		l.errs = append(l.errs, fmt.Errorf("%s is required", name))
	}
	return v
}

func (l *loader) int(name string, def int) int {
	v := l.str(name, strconv.Itoa(def))
	n, err := strconv.Atoi(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s: %w", name, err))
	}
	return n
}

func (l *loader) dur(name string, def time.Duration) time.Duration {
	v := l.str(name, def.String())
	d, err := time.ParseDuration(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s: %w", name, err))
	}
	return d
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

// Load reads and validates the configuration.
func Load() (Config, error) {
	l := &loader{}
	c := Config{
		Env:          l.str("MANDATE_ENV", "production"),
		PublicAddr:   l.str("PUBLIC_ADDR", ":8080"),
		InternalAddr: l.str("INTERNAL_ADDR", ":8443"),
		DatabaseURL:  l.req("DATABASE_URL"),
		DBMaxConns:   int32(l.int("DB_MAX_CONNS", 20)),
		NATSURL:      l.req("NATS_URL"),
		NATSCreds:    l.str("NATS_CREDS", ""),
		NATSReplicas: l.int("NATS_STREAM_REPLICAS", 3),

		Issuer:        l.req("OIDC_ISSUER"),
		Audience:      l.str("OIDC_AUDIENCE", "gateway"),
		JWKSURL:       l.req("OIDC_JWKS_URL"),
		AllowedAgents: list(l.str("ALLOWED_AGENT_CLIENTS", "mandate-agent")),

		SVIDMode:       l.str("SVID_MODE", "workload-api"),
		SVIDSocket:     l.str("SPIFFE_ENDPOINT_SOCKET", ""),
		SVIDCert:       l.str("SVID_CERT_FILE", ""),
		SVIDKey:        l.str("SVID_KEY_FILE", ""),
		SVIDBundle:     l.str("SVID_BUNDLE_FILE", ""),
		TrustDomain:    l.str("SPIFFE_TRUST_DOMAIN", "mandate.internal"),
		AllowedCallers: list(l.str("ALLOWED_CALLER_IDS", "spiffe://mandate.internal/ns/mandate/sa/orchestrator")),

		WAAppSecret:     []byte(l.req("WHATSAPP_APP_SECRET")),
		WAVerifyToken:   l.req("WHATSAPP_VERIFY_TOKEN"),
		WAToken:         l.req("WHATSAPP_ACCESS_TOKEN"),
		WAPhoneNumberID: l.req("WHATSAPP_PHONE_NUMBER_ID"),
		WABaseURL:       l.str("WHATSAPP_GRAPH_BASE_URL", "https://graph.facebook.com"),
		WAAPIVersion:    l.str("WHATSAPP_API_VERSION", "v21.0"),
		WAPerSecond:     float64(l.int("WHATSAPP_MAX_PER_SECOND", 80)),
		WATemplateLang:  l.str("WHATSAPP_TEMPLATE_LANG", "en"),
		WATplNotify:     l.str("WHATSAPP_TEMPLATE_NOTIFICATION", "mandate_notification"),
		WATplApproval:   l.str("WHATSAPP_TEMPLATE_APPROVAL", "mandate_approval_request"),
		WATplLink:       l.str("WHATSAPP_TEMPLATE_LINK", "mandate_link_account"),

		SigningKeyPEM: []byte(l.req("APPROVAL_SIGNING_KEY")),
		SigningKeyID:  l.str("APPROVAL_SIGNING_KEY_ID", ""),
		AssertionIss:  l.str("APPROVAL_ISSUER", "https://gateway.mandate.internal"),
		AssertionAud:  l.str("APPROVAL_AUDIENCE", "bank-agent"),

		GoogleClientID:     l.req("GOOGLE_CLIENT_ID"),
		GoogleClientSecret: l.req("GOOGLE_CLIENT_SECRET"),
		GoogleRedirectURL:  l.req("GOOGLE_REDIRECT_URL"),
		GoogleAuthURL:      l.str("GOOGLE_AUTH_URL", "https://accounts.google.com/o/oauth2/v2/auth"),
		GoogleTokenURL:     l.str("GOOGLE_TOKEN_URL", "https://oauth2.googleapis.com/token"),
		GmailAPIBase:       l.str("GMAIL_API_BASE", "https://gmail.googleapis.com"),

		SMTPAddr:           l.req("SMTP_ADDR"),
		SMTPUser:           l.str("SMTP_USERNAME", ""),
		SMTPPass:           l.str("SMTP_PASSWORD", ""),
		SMTPFrom:           l.req("SMTP_FROM"),
		SMTPAllowPlaintext: l.str("SMTP_ALLOW_PLAINTEXT", "false") == "true",

		LinkBaseURL:    l.req("LINK_BASE_URL"),
		ApprovalTTL:    l.dur("APPROVAL_TTL", 15*time.Minute),
		ApprovalMaxTTL: l.dur("APPROVAL_MAX_TTL", time.Hour),
		Retention:      l.dur("RETENTION", 14*24*time.Hour),
	}
	c.KEKs, c.KEKActive = l.keks()
	c.Delegation = l.delegation()
	if err := prodconfig.Environment("MANDATE_ENV", c.Env); err != nil {
		return c, errors.Join(append(l.errs, err)...) // R1: no silent fallback (ADR D33)
	}
	l.errs = append(l.errs, c.Delegation.validate(c.Env)...)
	if prodconfig.Strict(c.Env) {
		l.errs = append(l.errs, c.productionErrors()...)
	}
	return c, errors.Join(l.errs...)
}

// keks reads CREDENTIAL_KEKS ("k2026a:base64,k2025b:base64") and CREDENTIAL_KEK_ACTIVE.
func (l *loader) keks() (map[string][]byte, string) {
	keks := map[string][]byte{}
	for _, entry := range list(l.req("CREDENTIAL_KEKS")) {
		id, b64, ok := strings.Cut(entry, ":")
		key, err := base64.StdEncoding.DecodeString(b64)
		if !ok || err != nil {
			l.errs = append(l.errs, fmt.Errorf("CREDENTIAL_KEKS entry %q is not id:base64", id))
			continue
		}
		keks[id] = key
	}
	return keks, l.req("CREDENTIAL_KEK_ACTIVE")
}

// delegation reads the DELEGATION_* settings; an empty mode means observe.
func (l *loader) delegation() Delegation {
	_, modeSet := os.LookupEnv("DELEGATION_MODE")
	d := Delegation{
		Mode:              strings.ToLower(strings.TrimSpace(l.str("DELEGATION_MODE", ""))),
		ModeSet:           modeSet && strings.TrimSpace(os.Getenv("DELEGATION_MODE")) != "",
		TrustBundleFile:   l.str("DELEGATION_TRUST_BUNDLE_FILE", ""),
		RevocationURL:     l.str("DELEGATION_REVOCATION_URL", ""),
		JWKSURL:           l.str("DELEGATION_JWKS_URL", ""),
		JWKSFile:          l.str("DELEGATION_JWKS_FILE", ""),
		Refresh:           time.Duration(l.int("DELEGATION_REFRESH_SECONDS", 10)) * time.Second,
		MaxStaleness:      time.Duration(l.int("DELEGATION_MAX_STALENESS_SECONDS", 30)) * time.Second,
		TrustAuthorityIDs: list(l.str("DELEGATION_TRUST_AUTHORITY_IDS", "spiffe://mandate.internal/ns/mandate/sa/trust-authority")),
		TrustIssuer:       l.str("DELEGATION_TRUST_ISSUER", DefaultTrustIssuer),
	}
	if d.Mode == "" {
		d.Mode = "observe"
	}
	return d
}

// productionErrors refuses settings that are only acceptable in dev (AGENTS.md invariant 6, ADR
// D33). It runs in production and staging.
func (c Config) productionErrors() []error {
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%w (refused in %s)", err, c.Env))
		}
	}
	if c.SVIDMode == "insecure-dev" {
		errs = append(errs, fmt.Errorf("SVID_MODE=insecure-dev is refused in %s", c.Env))
	}
	if c.SMTPAllowPlaintext {
		errs = append(errs, fmt.Errorf("SMTP_ALLOW_PLAINTEXT is refused in %s", c.Env))
	}
	if prodconfig.HTTPS("LINK_BASE_URL", c.LinkBaseURL) != nil {
		errs = append(errs, fmt.Errorf("LINK_BASE_URL must be https in %s", c.Env))
	}
	add(prodconfig.PostgresVerified("DATABASE_URL", c.DatabaseURL))
	add(prodconfig.NATSSecured("NATS_URL", c.NATSURL, "NATS_CREDS", c.NATSCreds))
	for _, u := range []struct{ name, value string }{
		{"OIDC_ISSUER", c.Issuer}, {"OIDC_JWKS_URL", c.JWKSURL},
		{"GOOGLE_REDIRECT_URL", c.GoogleRedirectURL}, {"GOOGLE_AUTH_URL", c.GoogleAuthURL},
		{"GOOGLE_TOKEN_URL", c.GoogleTokenURL}, {"GMAIL_API_BASE", c.GmailAPIBase},
		{"WHATSAPP_GRAPH_BASE_URL", c.WABaseURL},
	} {
		add(prodconfig.HTTPS(u.name, u.value))
	}
	return errs
}

// validate refuses insecure delegation settings outside dev (AGENTS.md invariant 6), as the bank
// agent and the orchestrator do.
func (d Delegation) validate(env string) []error {
	var errs []error
	switch d.Mode {
	case "off", "observe", "enforce":
	default:
		return []error{fmt.Errorf("DELEGATION_MODE must be off, observe or enforce, not %q", d.Mode)}
	}
	if d.Refresh <= 0 || d.MaxStaleness <= 0 {
		errs = append(errs, errors.New("DELEGATION_REFRESH_SECONDS and DELEGATION_MAX_STALENESS_SECONDS must be positive"))
	}
	if env == "dev" {
		return errs
	}
	if !d.ModeSet {
		return append(errs, fmt.Errorf("DELEGATION_MODE must be set (observe or enforce) in %s", env)) // CXR-21
	}
	if d.Mode == "off" {
		return append(errs, fmt.Errorf("DELEGATION_MODE=off is refused in %s", env))
	}
	if d.TrustBundleFile == "" || d.RevocationURL == "" {
		errs = append(errs, errors.New("DELEGATION_TRUST_BUNDLE_FILE and DELEGATION_REVOCATION_URL are required when DELEGATION_MODE is observe or enforce"))
	}
	if d.RevocationURL != "" && prodconfig.HTTPS("DELEGATION_REVOCATION_URL", d.RevocationURL) != nil {
		errs = append(errs, errors.New("DELEGATION_REVOCATION_URL must be https"))
	}
	if d.JWKSURL != "" && prodconfig.HTTPS("DELEGATION_JWKS_URL", d.JWKSURL) != nil {
		errs = append(errs, errors.New("DELEGATION_JWKS_URL must be https")) // CXR-11
	}
	if len(d.TrustAuthorityIDs) == 0 {
		errs = append(errs, errors.New("DELEGATION_TRUST_AUTHORITY_IDS must not be empty"))
	}
	return errs
}
