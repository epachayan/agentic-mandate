package config

import (
	"strings"
	"testing"
)

func base(t *testing.T) {
	for k, v := range map[string]string{
		"DATABASE_URL": "postgres://db/trust?sslmode=verify-full", "NATS_URL": "tls://nats:4222", "NATS_CREDS_FILE": "/n.creds",
		"OIDC_ISSUER": "https://kc/realms/mandate", "OIDC_JWKS_URL": "https://kc/certs",
		"INTERMEDIATE_CERT_FILE": "i.pem", "INTERMEDIATE_KEY_FILE": "i.key", "TRUST_BUNDLE_FILE": "b.pem", "SIGNING_KEY_FILE": "s.key",
		"ISSUER_IDS": "spiffe://mandate.internal/ns/mandate/sa/orchestrator", "SVID_MODE": "files",
		"ALLOWED_CALLERS": "spiffe://mandate.internal/ns/mandate/sa/orchestrator",
		"WORKLOAD_SCOPES": "spiffe://mandate.internal/ns/mandate/sa/orchestrator=mail:read notify:send",
		"AMOUNT_CAPS":     "INR=50000000",
		"TRUST_ENV":       "production",
	} {
		t.Setenv(k, v)
	}
}

func TestProductionLoads(t *testing.T) {
	base(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Policy.WorkloadScopes["spiffe://mandate.internal/ns/mandate/sa/orchestrator"]; len(got) != 2 || c.Policy.AmountCaps["INR"] != 50_000_000 {
		t.Fatalf("policy %+v", c.Policy)
	}
}

func TestProductionRefusesInsecureSettings(t *testing.T) {
	cases := map[string]map[string]string{
		"insecure-dev SVIDs": {"SVID_MODE": "insecure-dev"},
		"plaintext issuer":   {"OIDC_ISSUER": "http://kc/realms/mandate"},
		"plaintext database": {"DATABASE_URL": "postgres://db/trust?sslmode=disable"},
		"no issuers":         {"ISSUER_IDS": ""},
		"no allow-list":      {"WORKLOAD_SCOPES": ""},
		"no signing key":     {"SIGNING_KEY_FILE": ""},
		"bad caps":           {"AMOUNT_CAPS": "INR=lots"},
		"default above max":  {"RUN_TTL": "2h"},
	}
	for name, over := range cases {
		t.Run(name, func(t *testing.T) {
			base(t)
			for k, v := range over {
				t.Setenv(k, v)
			}
			if _, err := Load(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestDevAllowsInsecureDev(t *testing.T) {
	base(t)
	t.Setenv("TRUST_ENV", "dev")
	t.Setenv("SVID_MODE", "insecure-dev")
	t.Setenv("OIDC_ISSUER", "http://127.0.0.1:58080/realms/mandate")
	if _, err := Load(); err != nil && !strings.Contains(err.Error(), "JWKS") {
		t.Fatal(err)
	}
}

// TestStrictEnvironmentsRefuseInsecureTransport (AGENTS.md invariant 6, ADR D33): production and
// staging refuse plaintext Postgres and NATS, and each refusal names the setting.
func TestStrictEnvironmentsRefuseInsecureTransport(t *testing.T) {
	cases := map[string]struct {
		set  map[string]string
		want string
	}{
		"insecure-dev SVIDs":     {map[string]string{"SVID_MODE": "insecure-dev"}, "refuses SVID_MODE=insecure-dev"},
		"plaintext issuer":       {map[string]string{"OIDC_ISSUER": "http://kc/realms/mandate"}, "requires https OIDC_ISSUER"},
		"plaintext jwks":         {map[string]string{"OIDC_JWKS_URL": "http://kc/certs"}, "requires https OIDC_ISSUER and OIDC_JWKS_URL"},
		"sslmode unset":          {map[string]string{"DATABASE_URL": "postgres://db/trust"}, "DATABASE_URL must set sslmode=verify-full"},
		"sslmode disable":        {map[string]string{"DATABASE_URL": "postgres://db/trust?sslmode=disable"}, "DATABASE_URL must set sslmode=verify-full"},
		"sslmode require":        {map[string]string{"DATABASE_URL": "postgres://db/trust?sslmode=require"}, "DATABASE_URL must set sslmode=verify-full"},
		"key-value no verify":    {map[string]string{"DATABASE_URL": "host=db dbname=trust sslmode=prefer"}, "DATABASE_URL must set sslmode=verify-full"},
		"default plaintext nats": {map[string]string{"NATS_URL": ""}, "NATS_URL must use tls://"},
		"plaintext nats":         {map[string]string{"NATS_URL": "nats://nats:4222"}, "NATS_URL must use tls://"},
		"no nats creds":          {map[string]string{"NATS_CREDS_FILE": ""}, "NATS_CREDS_FILE is required"},
	}
	for _, env := range []string{"production", "staging"} {
		for name, c := range cases {
			t.Run(env+"/"+name, func(t *testing.T) {
				base(t)
				t.Setenv("TRUST_ENV", env)
				for k, v := range c.set {
					t.Setenv(k, v)
				}
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("want an error containing %q, got %v", c.want, err)
				}
			})
		}
		t.Run(env+"/secure settings load", func(t *testing.T) {
			base(t)
			t.Setenv("TRUST_ENV", env)
			if _, err := Load(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestUnknownTrustEnvIsRefused: TRUST_ENV is an allow-list (ADR D33 R1); an empty value still
// means the production default.
func TestUnknownTrustEnvIsRefused(t *testing.T) {
	for _, env := range []string{"prod", "Production", "test", "development"} {
		t.Run(env, func(t *testing.T) {
			base(t)
			t.Setenv("TRUST_ENV", env)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "TRUST_ENV must be production, staging or dev") {
				t.Fatalf("got %v", err)
			}
		})
	}
	base(t)
	t.Setenv("TRUST_ENV", "")
	t.Setenv("DATABASE_URL", "postgres://db/trust?sslmode=disable")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "refused in production") {
		t.Fatalf("empty TRUST_ENV must mean production: %v", err)
	}
}

// TestDevAllowsPlaintextTransport: the e2e journey runs the trust authority in dev with plaintext
// Postgres and NATS.
func TestDevAllowsPlaintextTransport(t *testing.T) {
	base(t)
	for k, v := range map[string]string{
		"TRUST_ENV": "dev", "DATABASE_URL": "postgres://db/trust?sslmode=disable", "NATS_URL": "nats://nats:4222", "NATS_CREDS_FILE": "",
	} {
		t.Setenv(k, v)
	}
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
}

// TestHostlessOIDCURLsAreRefused: the OIDC https check parses the URL, so "https://" without a
// host is not accepted by a prefix match (ADR D33 R4).
func TestHostlessOIDCURLsAreRefused(t *testing.T) {
	for _, env := range []string{"production", "staging"} {
		for name, set := range map[string]map[string]string{
			"issuer":      {"OIDC_ISSUER": "https://"},
			"issuer port": {"OIDC_ISSUER": "https://:8443/realms/mandate"},
			"jwks":        {"OIDC_JWKS_URL": "https:///certs"},
		} {
			t.Run(env+"/"+name, func(t *testing.T) {
				base(t)
				t.Setenv("TRUST_ENV", env)
				for k, v := range set {
					t.Setenv(k, v)
				}
				if _, err := Load(); err == nil || !strings.Contains(err.Error(), "requires https OIDC_ISSUER and OIDC_JWKS_URL") {
					t.Fatalf("want the https refusal, got %v", err)
				}
			})
		}
	}
}

// TestMonitorCannotHoldAnotherRole: a log monitor that could also issue, revoke or carry scopes
// would not be read-only (ADR D37).
func TestMonitorCannotHoldAnotherRole(t *testing.T) {
	const monitor = "spiffe://mandate.internal/ns/mandate/sa/audit-monitor"
	base(t)
	t.Setenv("MONITOR_IDS", monitor)
	c, err := Load()
	if err != nil || len(c.MonitorIDs) != 1 {
		t.Fatalf("monitor alone: %v", err)
	}
	for _, name := range []string{"ISSUER_IDS", "OPERATOR_IDS", "WORKLOAD_SCOPES"} {
		t.Run(name, func(t *testing.T) {
			value := monitor
			if name == "WORKLOAD_SCOPES" {
				value += "=mail:read"
			}
			t.Setenv(name, value)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MONITOR_IDS") {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}
