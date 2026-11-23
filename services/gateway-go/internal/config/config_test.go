package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func baseEnv(t *testing.T) {
	t.Helper()
	for k, v := range map[string]string{
		"DATABASE_URL": "postgres://x?sslmode=verify-full", "NATS_URL": "tls://x:4222", "NATS_CREDS": "/n.creds", "OIDC_ISSUER": "https://idp", "OIDC_JWKS_URL": "https://idp/jwks",
		"WHATSAPP_APP_SECRET": "s", "WHATSAPP_VERIFY_TOKEN": "v", "WHATSAPP_ACCESS_TOKEN": "a", "WHATSAPP_PHONE_NUMBER_ID": "p",
		"APPROVAL_SIGNING_KEY": "k", "GOOGLE_CLIENT_ID": "g", "GOOGLE_CLIENT_SECRET": "g", "GOOGLE_REDIRECT_URL": "https://gw/cb",
		"SMTP_ADDR": "smtp:587", "SMTP_FROM": "a@b", "LINK_BASE_URL": "https://link/", "CREDENTIAL_KEKS": "k1:AAAA", "CREDENTIAL_KEK_ACTIVE": "k1",
		"DELEGATION_TRUST_BUNDLE_FILE": "/b.pem", "DELEGATION_REVOCATION_URL": "https://trust:8443/v1/revocations",
	} {
		t.Setenv(k, v)
	}
	t.Setenv("DELEGATION_MODE", "") // restored after the test
	_ = os.Unsetenv("DELEGATION_MODE")
}

// TestDelegationSettingsAreRefusedOutsideDev (AGENTS.md invariant 6, CXR-21): outside dev an
// unset mode, off, plaintext URLs and a missing bundle or list URL stop start-up.
func TestDelegationSettingsAreRefusedOutsideDev(t *testing.T) {
	for _, env := range []string{"production", "staging"} {
		cases := map[string]struct {
			set  map[string]string
			want string
		}{
			"unset mode":      {map[string]string{}, "must be set"},
			"off":             {map[string]string{"DELEGATION_MODE": "off"}, "off is refused"},
			"blank mode":      {map[string]string{"DELEGATION_MODE": "  "}, "must be set"},
			"unknown mode":    {map[string]string{"DELEGATION_MODE": "enforced"}, "must be off, observe or enforce"},
			"no bundle":       {map[string]string{"DELEGATION_MODE": "enforce", "DELEGATION_TRUST_BUNDLE_FILE": ""}, "are required"},
			"http list":       {map[string]string{"DELEGATION_MODE": "enforce", "DELEGATION_REVOCATION_URL": "http://trust/v1/revocations"}, "must be https"},
			"http jwks":       {map[string]string{"DELEGATION_MODE": "observe", "DELEGATION_JWKS_URL": "http://trust/jwks"}, "DELEGATION_JWKS_URL must be https"},
			"zero staleness":  {map[string]string{"DELEGATION_MODE": "enforce", "DELEGATION_MAX_STALENESS_SECONDS": "0"}, "must be positive"},
			"no trust author": {map[string]string{"DELEGATION_MODE": "enforce", "DELEGATION_TRUST_AUTHORITY_IDS": " , "}, "must not be empty"},
		}
		for name, c := range cases {
			t.Run(env+"/"+name, func(t *testing.T) {
				baseEnv(t)
				t.Setenv("MANDATE_ENV", env)
				for k, v := range c.set {
					t.Setenv(k, v)
				}
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("want an error containing %q, got %v", c.want, err)
				}
			})
		}
	}
}

func TestDelegationSettingsLoad(t *testing.T) {
	baseEnv(t)
	t.Setenv("MANDATE_ENV", "production")
	t.Setenv("DELEGATION_MODE", "Enforce")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	d := c.Delegation
	if d.Mode != "enforce" || !d.ModeSet || d.Refresh != 10*time.Second || d.MaxStaleness != 30*time.Second || d.TrustIssuer != DefaultTrustIssuer ||
		len(d.TrustAuthorityIDs) != 1 || d.TrustAuthorityIDs[0] != "spiffe://mandate.internal/ns/mandate/sa/trust-authority" {
		t.Fatalf("defaults: %+v", d)
	}
	// dev may leave the mode unset (observe) or switch it off
	t.Setenv("MANDATE_ENV", "dev")
	t.Setenv("SMTP_ALLOW_PLAINTEXT", "true")
	for _, m := range []string{"", "off"} {
		t.Setenv("DELEGATION_MODE", m)
		c, err := Load()
		if err != nil {
			t.Fatalf("dev with mode %q: %v", m, err)
		}
		if want := map[string]string{"": "observe", "off": "off"}[m]; c.Delegation.Mode != want {
			t.Fatalf("dev mode %q -> %q", m, c.Delegation.Mode)
		}
	}
}

// TestProductionRefusesInsecureTransport (AGENTS.md invariant 6, ADR D33): production and staging
// refuse plaintext transport, http endpoints and dev-only switches; MANDATE_ENV is an allow-list.
func TestProductionRefusesInsecureTransport(t *testing.T) {
	cases := map[string]struct {
		set  map[string]string
		want string
	}{
		"insecure-dev SVIDs":  {map[string]string{"SVID_MODE": "insecure-dev"}, "SVID_MODE=insecure-dev is refused"},
		"smtp plaintext":      {map[string]string{"SMTP_ALLOW_PLAINTEXT": "true"}, "SMTP_ALLOW_PLAINTEXT is refused"},
		"http link base":      {map[string]string{"LINK_BASE_URL": "http://link/"}, "LINK_BASE_URL must be https"},
		"db sslmode unset":    {map[string]string{"DATABASE_URL": "postgres://db/gw"}, "DATABASE_URL must set sslmode=verify-full"},
		"db sslmode disable":  {map[string]string{"DATABASE_URL": "postgres://db/gw?sslmode=disable"}, "DATABASE_URL must set sslmode=verify-full"},
		"db sslmode require":  {map[string]string{"DATABASE_URL": "host=db sslmode=require"}, "DATABASE_URL must set sslmode=verify-full"},
		"plaintext nats":      {map[string]string{"NATS_URL": "nats://nats:4222"}, "NATS_URL must use tls://"},
		"one plaintext nats":  {map[string]string{"NATS_URL": "tls://a:4222,nats://b:4222"}, "NATS_URL must use tls://"},
		"no nats creds":       {map[string]string{"NATS_CREDS": ""}, "NATS_CREDS is required"},
		"http issuer":         {map[string]string{"OIDC_ISSUER": "http://kc/realms/mandate"}, "OIDC_ISSUER must be an https:// URL"},
		"http jwks":           {map[string]string{"OIDC_JWKS_URL": "http://kc/certs"}, "OIDC_JWKS_URL must be an https:// URL"},
		"http redirect":       {map[string]string{"GOOGLE_REDIRECT_URL": "http://gw/cb"}, "GOOGLE_REDIRECT_URL must be an https:// URL"},
		"http google auth":    {map[string]string{"GOOGLE_AUTH_URL": "http://fake/auth"}, "GOOGLE_AUTH_URL must be an https:// URL"},
		"http google token":   {map[string]string{"GOOGLE_TOKEN_URL": "http://fake/token"}, "GOOGLE_TOKEN_URL must be an https:// URL"},
		"http gmail":          {map[string]string{"GMAIL_API_BASE": "http://fake"}, "GMAIL_API_BASE must be an https:// URL"},
		"http whatsapp graph": {map[string]string{"WHATSAPP_GRAPH_BASE_URL": "http://fake"}, "WHATSAPP_GRAPH_BASE_URL must be an https:// URL"},
	}
	for _, env := range []string{"production", "staging"} {
		for name, c := range cases {
			t.Run(env+"/"+name, func(t *testing.T) {
				baseEnv(t)
				t.Setenv("MANDATE_ENV", env)
				t.Setenv("DELEGATION_MODE", "enforce")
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
			baseEnv(t)
			t.Setenv("MANDATE_ENV", env)
			t.Setenv("DELEGATION_MODE", "enforce")
			if _, err := Load(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestUnknownEnvironmentIsRefused: MANDATE_ENV is an allow-list; a typo or an empty value stops
// start-up instead of falling back to a weaker or stronger mode silently (ADR D33 R1).
func TestUnknownEnvironmentIsRefused(t *testing.T) {
	for _, env := range []string{"", "prod", "Production", "test", "development"} {
		t.Run(env, func(t *testing.T) {
			baseEnv(t)
			t.Setenv("MANDATE_ENV", env)
			t.Setenv("DELEGATION_MODE", "enforce")
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "MANDATE_ENV must be production, staging or dev") {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// TestDevAllowsPlaintextTransport: the e2e journey and the demo run in dev with plaintext NATS,
// Postgres and http identity endpoints; none of the ADR D33 refusals apply there.
func TestDevAllowsPlaintextTransport(t *testing.T) {
	baseEnv(t)
	for k, v := range map[string]string{
		"MANDATE_ENV": "dev", "DATABASE_URL": "postgres://db/gw?sslmode=disable", "NATS_URL": "nats://nats:4222", "NATS_CREDS": "",
		"OIDC_ISSUER": "http://kc/realms/mandate", "OIDC_JWKS_URL": "http://kc/certs", "GOOGLE_TOKEN_URL": "http://fake/token",
		"LINK_BASE_URL": "http://link/", "SVID_MODE": "insecure-dev",
	} {
		t.Setenv(k, v)
	}
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
}

// TestHostlessHTTPSIsRefused: the https checks parse the URL, so "https://" without a host is not
// accepted by a prefix match (ADR D33 R4).
func TestHostlessHTTPSIsRefused(t *testing.T) {
	cases := map[string]struct {
		set  map[string]string
		want string
	}{
		"link base":      {map[string]string{"LINK_BASE_URL": "https://"}, "LINK_BASE_URL must be https"},
		"link base port": {map[string]string{"LINK_BASE_URL": "https://:443/"}, "LINK_BASE_URL must be https"},
		"revocation":     {map[string]string{"DELEGATION_REVOCATION_URL": "https://"}, "DELEGATION_REVOCATION_URL must be https"},
		"jwks":           {map[string]string{"DELEGATION_JWKS_URL": "https:///jwks"}, "DELEGATION_JWKS_URL must be https"},
	}
	for _, env := range []string{"production", "staging"} {
		for name, c := range cases {
			t.Run(env+"/"+name, func(t *testing.T) {
				baseEnv(t)
				t.Setenv("MANDATE_ENV", env)
				t.Setenv("DELEGATION_MODE", "enforce")
				for k, v := range c.set {
					t.Setenv(k, v)
				}
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("want an error containing %q, got %v", c.want, err)
				}
			})
		}
	}
}
