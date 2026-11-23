package main

import (
	"strings"
	"testing"
)

// TestMigrationRefusesPlaintextPostgres checks that migrate applies serve's Postgres TLS rule
// (ADR D33 R2): the migration Job sets no MANDATE_ENV, so unset means production.
func TestMigrationRefusesPlaintextPostgres(t *testing.T) {
	env := func(vars map[string]string) func(string) string {
		return func(k string) string { return vars[k] }
	}
	for _, mode := range []string{"", "production", "staging"} {
		for _, dsn := range []string{"postgres://u@db/gw", "postgres://u@db/gw?sslmode=disable", "postgres://u@db/gw?sslmode=require"} {
			_, err := migrationDSN(env(map[string]string{"MANDATE_ENV": mode, "DATABASE_URL": dsn}))
			if err == nil || !strings.Contains(err.Error(), "sslmode=verify-full") {
				t.Fatalf("MANDATE_ENV=%q %s: want refusal, got %v", mode, dsn, err)
			}
		}
		const ok = "postgres://u@db/gw?sslmode=verify-full"
		if got, err := migrationDSN(env(map[string]string{"MANDATE_ENV": mode, "DATABASE_URL": ok})); err != nil || got != ok {
			t.Fatalf("MANDATE_ENV=%q verified: %q %v", mode, got, err)
		}
	}
	if _, err := migrationDSN(env(map[string]string{"MANDATE_ENV": "dev", "DATABASE_URL": "postgres://u@db/gw?sslmode=disable"})); err != nil {
		t.Fatalf("dev must allow plaintext: %v", err)
	}
	if _, err := migrationDSN(env(map[string]string{"MANDATE_ENV": "prod", "DATABASE_URL": "postgres://u@db/gw?sslmode=verify-full"})); err == nil {
		t.Fatal("unknown MANDATE_ENV must be refused")
	}
	if _, err := migrationDSN(env(map[string]string{"MANDATE_ENV": "dev"})); err == nil {
		t.Fatal("missing DATABASE_URL must be refused")
	}
}
