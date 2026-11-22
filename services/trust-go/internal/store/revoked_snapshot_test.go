package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

// TestRevokedReadsOneSnapshot: a revocation committed between the two reads of Revoked must not
// appear under the old list number. Postgres only (the memory store reads under one mutex).
func TestRevokedReadsOneSnapshot(t *testing.T) {
	s, ok := stores(t)["postgres"]
	if !ok {
		t.Skip("MANDATE_TEST_PG_DSN not set")
	}
	pg := s.(*Postgres)
	ctx := context.Background()
	if _, err := pg.Revoke(ctx, Revocation{ID: "rev_s1", By: BySerial, Value: "a1", Reason: "x", At: t0},
		[]string{"a1"}, idem("ks1", "fps1"), entry(audit.ActionRevoke, "a1"), evt); err != nil {
		t.Fatal(err)
	}
	pg.afterRevokedNumber = func() {
		pg.afterRevokedNumber = nil
		if _, err := pg.Revoke(ctx, Revocation{ID: "rev_s2", By: BySerial, Value: "b1", Reason: "x", At: t0},
			[]string{"b1"}, idem("ks2", "fps2"), entry(audit.ActionRevoke, "b1"), evt); err != nil {
			t.Error(err)
		}
	}
	list, num, err := pg.Revoked(ctx, t0, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if num != 1 || strings.Join(list, ",") != "a1" {
		t.Fatalf("number %d with serials %v: the two reads saw different states", num, list)
	}
	list, num, _ = pg.Revoked(ctx, t0, 30*time.Second)
	if num != 2 || strings.Join(list, ",") != "a1,b1" {
		t.Fatalf("after: %d %v", num, list)
	}
}
