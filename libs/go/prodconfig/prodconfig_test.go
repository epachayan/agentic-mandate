package prodconfig

import (
	"strings"
	"testing"
)

func TestEnvironment(t *testing.T) {
	for _, env := range []string{"production", "staging", "dev"} {
		if err := Environment("X_ENV", env); err != nil {
			t.Fatalf("%s: %v", env, err)
		}
	}
	for _, env := range []string{"", "prod", "Production", "test", "development"} {
		if err := Environment("X_ENV", env); err == nil || !strings.Contains(err.Error(), "X_ENV must be production, staging or dev") {
			t.Fatalf("%q accepted: %v", env, err)
		}
	}
	if Strict("dev") || !Strict("staging") || !Strict("production") {
		t.Fatal("Strict")
	}
}

func TestPostgresVerified(t *testing.T) {
	good := []string{
		"postgres://u:p@db:5432/x?sslmode=verify-full",
		"postgresql://db/x?sslrootcert=/ca.pem&sslmode=verify-ca",
		"postgres://db/x?sslmode=disable&sslmode=verify-full", // the last value wins, as in pgx
		"host=db dbname=x sslmode=verify-full",
		"host=db sslmode = 'verify-full' password='a b\\'c'",
		"sslmode=disable host=db sslmode=verify-ca",
	}
	for _, dsn := range good {
		if err := PostgresVerified("DATABASE_URL", dsn); err != nil {
			t.Fatalf("%q: %v", dsn, err)
		}
	}
	bad := map[string]string{
		"postgres://db/x":                                        "not unset",
		"postgres://db/x?sslmode=disable":                        "not disable",
		"postgres://db/x?sslmode=require":                        "not require",
		"postgres://db/x?application_name=sslmode%3Dverify-full": "not unset",
		"postgres://db/x?sslmode=verify-full&sslmode=prefer":     "not prefer",
		"host=db dbname=x":                                       "not unset",
		"host=db sslmode=prefer":                                 "not prefer",
		"host=db application_name='sslmode=verify-full'":         "not unset",
		"host=db sslmode":                                        "missing",
		"host=db password='open":                                 "unterminated",
		"postgres://db:port/x?sslmode=verify-full":               "not a valid URL",
	}
	for dsn, want := range bad {
		err := PostgresVerified("DATABASE_URL", dsn)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "DATABASE_URL") {
			t.Fatalf("%q: want %q, got %v", dsn, want, err)
		}
	}
}

func TestNATSSecured(t *testing.T) {
	if err := NATSSecured("NATS_URL", "tls://a:4222, tls://b:4222", "NATS_CREDS", "/c.creds"); err != nil {
		t.Fatal(err)
	}
	bad := map[[2]string]string{
		{"nats://a:4222", "/c"}:              "must use tls://",
		{"tls://a:4222,nats://b:4222", "/c"}: "must use tls://",
		{"tls://a:4222", ""}:                 "NATS_CREDS is required",
		{"tls://a:4222", "  "}:               "NATS_CREDS is required",
		{"", "/c"}:                           "NATS_URL is required",
		{"tls://", "/c"}:                     "must use tls://",
		{"a:4222", "/c"}:                     "must use tls://",
	}
	for in, want := range bad {
		if err := NATSSecured("NATS_URL", in[0], "NATS_CREDS", in[1]); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v: want %q, got %v", in, want, err)
		}
	}
}

func TestHTTPS(t *testing.T) {
	if err := HTTPS("OIDC_ISSUER", "https://kc/realms/mandate"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", "http://kc/realms/mandate", "https://", "kc/realms", "HTTP://kc", "ftp://kc"} {
		if err := HTTPS("OIDC_ISSUER", raw); err == nil || !strings.Contains(err.Error(), "OIDC_ISSUER must be an https:// URL") {
			t.Fatalf("%q accepted: %v", raw, err)
		}
	}
}

func TestMigration(t *testing.T) {
	const verified = "postgres://u@db/x?sslmode=verify-full"
	for _, env := range []string{"", "production", "staging"} {
		if err := Migration("X_ENV", env, "DATABASE_URL", verified); err != nil {
			t.Fatalf("%q verified: %v", env, err)
		}
		for _, dsn := range []string{
			"postgres://u@db/x", "postgres://u@db/x?sslmode=disable", "postgres://u@db/x?sslmode=prefer",
			"postgres://u@db/x?sslmode=require", "host=db sslmode=disable",
		} {
			err := Migration("X_ENV", env, "DATABASE_URL", dsn)
			if err == nil || !strings.Contains(err.Error(), "DATABASE_URL must set sslmode=verify-full") {
				t.Fatalf("%q %q: want sslmode refusal, got %v", env, dsn, err)
			}
		}
	}
	for _, dsn := range []string{"postgres://u@db/x?sslmode=disable", verified} {
		if err := Migration("X_ENV", "dev", "DATABASE_URL", dsn); err != nil {
			t.Fatalf("dev %q: %v", dsn, err)
		}
	}
	if err := Migration("X_ENV", "prod", "DATABASE_URL", verified); err == nil || !strings.Contains(err.Error(), "X_ENV must be") {
		t.Fatalf("unknown environment: got %v", err)
	}
	if err := Migration("X_ENV", "dev", "DATABASE_URL", ""); err == nil || !strings.Contains(err.Error(), "DATABASE_URL is required") {
		t.Fatalf("empty dsn: got %v", err)
	}
}

func TestHTTPSNeedsAHostname(t *testing.T) {
	for _, raw := range []string{"https://:443", "https:///path", "https://user@/x"} {
		if err := HTTPS("X_URL", raw); err == nil {
			t.Fatalf("%q accepted", raw)
		}
	}
}
