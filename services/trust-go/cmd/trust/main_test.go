package main

import (
	"strings"
	"testing"
)

// TestMigrationRefusesPlaintextPostgres checks that migrate applies serve's Postgres TLS rule
// (ADR D33 R2): the migration Job sets no TRUST_ENV, so unset means production.
func TestMigrationRefusesPlaintextPostgres(t *testing.T) {
	for _, env := range []string{"", "production", "staging"} {
		for _, dsn := range []string{"postgres://u@db/trust", "postgres://u@db/trust?sslmode=disable", "host=db sslmode=prefer"} {
			if err := migrationCheck(env, dsn); err == nil || !strings.Contains(err.Error(), "sslmode=verify-full") {
				t.Fatalf("TRUST_ENV=%q %s: want refusal, got %v", env, dsn, err)
			}
		}
		if err := migrationCheck(env, "postgres://u@db/trust?sslmode=verify-full"); err != nil {
			t.Fatalf("TRUST_ENV=%q verified: %v", env, err)
		}
	}
	if err := migrationCheck("dev", "postgres://u@db/trust?sslmode=disable"); err != nil {
		t.Fatalf("dev must allow plaintext (e2e): %v", err)
	}
	if err := migrationCheck("prod", "postgres://u@db/trust?sslmode=verify-full"); err == nil {
		t.Fatal("unknown TRUST_ENV must be refused")
	}
	if err := migrationCheck("dev", ""); err == nil {
		t.Fatal("missing DATABASE_URL must be refused")
	}
}
