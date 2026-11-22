package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

type tamperer interface{ TamperAudit(seq int64, sub string) }

// stores returns every implementation; Postgres runs when MANDATE_TEST_PG_DSN points at a database
// (CI starts one); each run uses its own schema.
func stores(t *testing.T) map[string]Store {
	t.Helper()
	out := map[string]Store{"memory": NewMemory()}
	dsn := os.Getenv("MANDATE_TEST_PG_DSN")
	if dsn == "" {
		return out
	}
	ctx := context.Background()
	schema := fmt.Sprintf("t_%d", time.Now().UnixNano())
	admin, err := OpenPostgres(ctx, dsn, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	admin.Close()
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	pg, err := OpenPostgres(ctx, dsn+sep+"search_path="+schema, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pg.Migrate(ctx); err != nil { // idempotent
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		pg.Close()
	})
	out["postgres"] = pg
	return out
}

var t0 = time.Date(2026, 11, 7, 10, 0, 0, 0, time.UTC)

func cert(serial, kind, run, parent string) Certificate {
	return Certificate{Serial: serial, Kind: kind, Subject: "u1", Workload: "spiffe://mandate.internal/ns/mandate/sa/orchestrator", RunID: run,
		ParentSerial: parent, IssuedAt: t0, NotAfter: t0.Add(30 * time.Minute), DER: []byte{0x30, 0x00}}
}

func entry(action, serial string) audit.Entry {
	return audit.Entry{At: t0, Action: action, Outcome: audit.OutcomeOK, Workload: "w", ClientID: "mandate-agent", Sub: "u1",
		RunID: "run_1", Serial: serial, Detail: map[string]string{"k": "v"}}
}

func idem(key, fp string) IdempotencyRecord {
	return IdempotencyRecord{Workload: "w", Key: key, Fingerprint: fp, Status: 201, Body: []byte(`{"serial":"a1"}`)}
}

func evt(n int64, added []string) (Outbox, error) {
	return Outbox{Subject: "mandate.trust.revoked", MsgID: fmt.Sprintf("evt_%d_%d", n, time.Now().UnixNano()), Payload: []byte(strings.Join(added, ","))}, nil
}

func TestStoreContract(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()

			// issue, idempotency
			if err := s.Issue(ctx, cert("a1", "run", "run_1", ""), idem("k1", "fp1"), entry(audit.ActionIssue, "a1")); err != nil {
				t.Fatal(err)
			}
			got, err := s.Idempotency(ctx, "w", "k1")
			if err != nil || got == nil || got.Fingerprint != "fp1" || string(got.Body) != `{"serial":"a1"}` {
				t.Fatalf("idempotency %+v %v", got, err)
			}
			if miss, _ := s.Idempotency(ctx, "other-workload", "k1"); miss != nil {
				t.Fatal("idempotency keys must be scoped per workload")
			}
			if err := s.Issue(ctx, cert("a9", "run", "run_9", ""), idem("k1", "different"), entry(audit.ActionIssue, "a9")); !errors.Is(err, ErrIdempotencyConflict) {
				t.Fatalf("same key, different body: %v", err)
			}
			if _, err := s.Certificate(ctx, "a9"); !errors.Is(err, ErrNotFound) {
				t.Fatal("a refused issue must not store the certificate")
			}
			if err := s.Issue(ctx, cert("b1", "payment", "run_1", "a1"), idem("k2", "fp2"), entry(audit.ActionIssue, "b1")); err != nil {
				t.Fatal(err)
			}
			if err := s.Issue(ctx, cert("b2", "payment", "run_1", "a1"), idem("k3", "fp3"), entry(audit.ActionIssue, "b2")); err != nil {
				t.Fatal(err)
			}
			if n, _ := s.CountPayments(ctx, "run_1"); n != 2 {
				t.Fatalf("payments for run_1: %d", n)
			}
			kids, _ := s.Certs(ctx, ByParent, "a1", t0)
			if len(kids) != 2 {
				t.Fatalf("children of a1: %v", kids)
			}
			if expired, _ := s.Certs(ctx, ByRunID, "run_1", t0.Add(time.Hour)); len(expired) != 0 {
				t.Fatal("expired certificates must not be returned")
			}
			c, err := s.Certificate(ctx, "b1")
			if err != nil || c.ParentSerial != "a1" || !c.NotAfter.Equal(t0.Add(30*time.Minute)) {
				t.Fatalf("cert %+v %v", c, err)
			}

			// revocation: number moves only when something new is revoked
			r := Revocation{ID: "rev_1", By: ByRunID, Value: "run_1", Reason: "done", At: t0}
			n1, err := s.Revoke(ctx, r, []string{"a1", "b1", "b2"}, idem("k4", "fp4"), entry(audit.ActionRevoke, ""), evt)
			if err != nil || n1 != 1 {
				t.Fatalf("revoke: %d %v", n1, err)
			}
			r2 := Revocation{ID: "rev_2", By: BySerial, Value: "a1", Reason: "again", At: t0}
			n2, err := s.Revoke(ctx, r2, []string{"a1"}, idem("k5", "fp5"), entry(audit.ActionRevoke, "a1"), evt)
			if err != nil || n2 != 1 {
				t.Fatalf("re-revoking must not change the list number: %d %v", n2, err)
			}
			list, num, _ := s.Revoked(ctx, t0, 30*time.Second)
			if num != 1 || strings.Join(list, ",") != "a1,b1,b2" {
				t.Fatalf("list %v %d", list, num)
			}
			if later, _, _ := s.Revoked(ctx, t0.Add(31*time.Minute), 30*time.Second); len(later) != 0 {
				t.Fatalf("expired serials must leave the list: %v", later)
			}
			if ok, _ := s.IsRevoked(ctx, "b2"); !ok {
				t.Fatal("b2 not revoked")
			}
			out, _ := s.ClaimOutbox(ctx, 10, time.Minute, t0)
			if len(out) != 1 || string(out[0].Payload) != "a1,b1,b2" {
				t.Fatalf("outbox %+v (one event, only for the change)", out)
			}
			if again, _ := s.ClaimOutbox(ctx, 10, time.Minute, t0); len(again) != 0 {
				t.Fatal("leased records must not be claimed twice")
			}
			if err := s.MarkPublished(ctx, []int64{out[0].ID}); err != nil {
				t.Fatal(err)
			}
			if after, _ := s.ClaimOutbox(ctx, 10, time.Minute, t0.Add(2*time.Minute)); len(after) != 0 {
				t.Fatal("published records must not come back")
			}

			// blocks
			until := t0.Add(time.Hour)
			rb := Revocation{ID: "rev_3", By: BySub, Value: "u7", Reason: "kill", At: t0, BlockUntil: &until}
			if _, err := s.Revoke(ctx, rb, nil, idem("k6", "fp6"), entry(audit.ActionRevoke, ""), evt); err != nil {
				t.Fatal(err)
			}
			if b, _ := s.Blocked(ctx, "u7", "w", t0.Add(time.Minute)); !b {
				t.Fatal("u7 should be blocked")
			}
			if b, _ := s.Blocked(ctx, "u7", "w", t0.Add(2*time.Hour)); b {
				t.Fatal("block must end at block_until")
			}
			if b, _ := s.Blocked(ctx, "u8", "w", t0.Add(time.Minute)); b {
				t.Fatal("u8 is not blocked")
			}

			// audit chain verifies, and a deny is logged too
			if err := s.Deny(ctx, audit.Entry{At: t0, Action: audit.ActionIssue, Outcome: audit.OutcomeDeny, Detail: map[string]string{"type": "scope_widening"}}); err != nil {
				t.Fatal(err)
			}
			log, _ := s.Audit(ctx)
			head, err := audit.Verify(log)
			if err != nil || len(log) != 7 {
				t.Fatalf("audit %d entries: %v", len(log), err)
			}
			seq, h, _ := s.AuditHead(ctx)
			if seq != 7 || string(h) != string(head) {
				t.Fatal("audit head does not match the verified chain")
			}
			s.(tamperer).TamperAudit(3, "someone-else")
			log, _ = s.Audit(ctx)
			if _, err := audit.Verify(log); !errors.Is(err, audit.ErrBroken) {
				t.Fatalf("tampering with one row must break the chain, got %v", err)
			}
		})
	}
}

// TestConcurrentAuditAppendsStayChained: parallel issues must still produce one unbroken chain.
func TestConcurrentAuditAppendsStayChained(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			var wg sync.WaitGroup
			for i := range 20 {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					serial := fmt.Sprintf("c%d", i)
					if err := s.Issue(ctx, cert(serial, "run", "run_c", ""), idem("kc"+serial, "fp"), entry(audit.ActionIssue, serial)); err != nil {
						t.Error(err)
					}
				}(i)
			}
			wg.Wait()
			log, _ := s.Audit(ctx)
			if _, err := audit.Verify(log); err != nil || len(log) != 20 {
				t.Fatalf("%d entries: %v", len(log), err)
			}
		})
	}
}
