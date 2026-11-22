package config

import (
	"strings"
	"testing"
)

func base(t *testing.T) {
	for k, v := range map[string]string{
		"DATABASE_URL": "postgres://db/trust", "OIDC_ISSUER": "https://kc/realms/mandate", "OIDC_JWKS_URL": "https://kc/certs",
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
