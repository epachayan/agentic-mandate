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
		"DATABASE_URL": "postgres://x", "NATS_URL": "nats://x", "OIDC_ISSUER": "https://idp", "OIDC_JWKS_URL": "https://idp/jwks",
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
