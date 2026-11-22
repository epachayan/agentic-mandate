package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/gateway/internal/canon"
	"github.com/epachayan/agentic-mandate/gateway/internal/model"
)

// Every Store implementation must pass this suite. Postgres runs when MANDATE_TEST_PG_DSN points
// at an empty database (CI starts one); each run uses its own schema.
func stores(t *testing.T) map[string]model.Store {
	t.Helper()
	out := map[string]model.Store{"memory": NewMemory()}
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
	pg, err := OpenPostgres(ctx, dsn+"&search_path="+schema, 10)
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

func approval(id, idem string) model.Approval {
	in := canon.Intent{Amount: "2500.00", Currency: "INR", MandateID: "m1", PayeeID: "p1", Reference: "ref", Subject: "u1"}
	return model.Approval{ID: id, Subject: "u1", WaID: "919800000001", CorrelationID: "run-1", Intent: in, IntentHash: in.Hash(),
		Display: model.Display{PayeeName: "BESCOM", MaskedAccount: "XXXX1234"}, Status: model.ApprovalPending,
		IdempotencyKey: idem, CreatedAt: t0, ExpiresAt: t0.Add(15 * time.Minute)}
}

func evt(id string) model.OutboxRecord {
	return model.OutboxRecord{Subject: "mandate.test", MsgID: id, Payload: []byte(`{}`)}
}

func TestStoreContract(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()

			t.Run("inbound dedupe and window", func(t *testing.T) {
				e := evt("evt-in-1")
				if err := s.RecordInbound(ctx, "wamid.1", "919800000001", t0, &e); err != nil {
					t.Fatal(err)
				}
				if err := s.RecordInbound(ctx, "wamid.1", "919800000001", t0, &e); !errors.Is(err, model.ErrDuplicate) {
					t.Fatalf("redelivery: %v", err)
				}
				_ = s.RecordInbound(ctx, "wamid.0", "919800000001", t0.Add(-time.Hour), nil) // older message must not move the window back
				got, err := s.LastInbound(ctx, "919800000001")
				if err != nil || !got.Equal(t0) {
					t.Fatalf("window %v %v", got, err)
				}
				if _, err := s.LastInbound(ctx, "910000000000"); !errors.Is(err, model.ErrNotFound) {
					t.Fatalf("unknown wa_id: %v", err)
				}
			})

			t.Run("approval idempotency", func(t *testing.T) {
				a := approval("apv_aaaaaaaaaaaaaaaaaaaaaa", "idem-1")
				got, created, err := s.CreateApproval(ctx, a)
				if err != nil || !created || got.ID != a.ID {
					t.Fatalf("create: %v %v", created, err)
				}
				replay := approval("apv_bbbbbbbbbbbbbbbbbbbbbb", "idem-1")
				got, created, err = s.CreateApproval(ctx, replay)
				if err != nil || created || got.ID != a.ID {
					t.Fatalf("replay should return original: %+v %v %v", got.ID, created, err)
				}
				changed := approval("apv_cccccccccccccccccccccc", "idem-1")
				changed.Intent.Amount = "9999.00"
				changed.IntentHash = changed.Intent.Hash()
				if _, _, err := s.CreateApproval(ctx, changed); !errors.Is(err, model.ErrConflict) {
					t.Fatalf("different intent under same key: %v", err)
				}
				back, err := s.GetApproval(ctx, a.ID)
				if err != nil || back.Intent != a.Intent || back.Display != a.Display || back.Status != model.ApprovalPending {
					t.Fatalf("round trip: %+v %v", back, err)
				}
			})

			t.Run("decide exactly once under concurrency", func(t *testing.T) {
				a := approval("apv_dddddddddddddddddddddd", "idem-2")
				if _, _, err := s.CreateApproval(ctx, a); err != nil {
					t.Fatal(err)
				}
				var wg sync.WaitGroup
				results := make(chan error, 8)
				for i := 0; i < 8; i++ {
					wg.Add(1)
					go func(i int) {
						defer wg.Done()
						results <- s.DecideApproval(ctx, a.ID, model.ApprovalApproved, t0.Add(time.Minute), fmt.Sprintf("wamid.d%d", i), evt(fmt.Sprintf("evt-d-%d", i)))
					}(i)
				}
				wg.Wait()
				close(results)
				ok := 0
				for err := range results {
					if err == nil {
						ok++
					} else if !errors.Is(err, model.ErrConflict) {
						t.Fatalf("unexpected: %v", err)
					}
				}
				if ok != 1 {
					t.Fatalf("%d winners, want 1", ok)
				}
				got, _ := s.GetApproval(ctx, a.ID)
				if got.Status != model.ApprovalApproved || got.DecidedAt == nil {
					t.Fatalf("after decide: %+v", got)
				}
			})

			t.Run("redelivered reply is duplicate not conflict", func(t *testing.T) {
				a := approval("apv_eeeeeeeeeeeeeeeeeeeeee", "idem-3")
				_, _, _ = s.CreateApproval(ctx, a)
				if err := s.DecideApproval(ctx, a.ID, model.ApprovalRejected, t0, "wamid.e", evt("evt-e")); err != nil {
					t.Fatal(err)
				}
				if err := s.DecideApproval(ctx, a.ID, model.ApprovalRejected, t0, "wamid.e", evt("evt-e2")); !errors.Is(err, model.ErrDuplicate) {
					t.Fatalf("redelivery: %v", err)
				}
				if err := s.DecideApproval(ctx, "apv_missingmissingmissing", model.ApprovalRejected, t0, "", evt("evt-x")); !errors.Is(err, model.ErrNotFound) {
					t.Fatalf("missing: %v", err)
				}
			})

			t.Run("expiry scan", func(t *testing.T) {
				a := approval("apv_ffffffffffffffffffffff", "idem-4")
				_, _, _ = s.CreateApproval(ctx, a)
				due, err := s.DueForExpiry(ctx, t0.Add(16*time.Minute), 100)
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, d := range due {
					if d.Status != model.ApprovalPending {
						t.Fatalf("non-pending in expiry scan: %s", d.ID)
					}
					found = found || d.ID == a.ID
				}
				if !found {
					t.Fatal("due approval not returned")
				}
				if due, _ := s.DueForExpiry(ctx, t0.Add(time.Minute), 100); len(due) != 0 {
					t.Fatalf("not yet due returned: %d", len(due))
				}
			})

			t.Run("oauth state single use", func(t *testing.T) {
				_ = s.PutOAuthState(ctx, model.OAuthState{State: "st-1", Subject: "u1", Verifier: "v", ExpiresAt: t0.Add(10 * time.Minute)})
				if _, err := s.TakeOAuthState(ctx, "st-1", t0); err != nil {
					t.Fatal(err)
				}
				if _, err := s.TakeOAuthState(ctx, "st-1", t0); !errors.Is(err, model.ErrNotFound) {
					t.Fatalf("second take: %v", err)
				}
				_ = s.PutOAuthState(ctx, model.OAuthState{State: "st-2", Subject: "u1", Verifier: "v", ExpiresAt: t0})
				if _, err := s.TakeOAuthState(ctx, "st-2", t0.Add(time.Second)); !errors.Is(err, model.ErrNotFound) {
					t.Fatalf("expired state: %v", err)
				}
			})

			t.Run("notification claims", func(t *testing.T) {
				ok, _ := s.ClaimNotification(ctx, "u1", "n1", t0, time.Minute)
				again, _ := s.ClaimNotification(ctx, "u1", "n1", t0.Add(time.Second), time.Minute)
				if !ok || again {
					t.Fatalf("claim %v again %v", ok, again)
				}
				stale, _ := s.ClaimNotification(ctx, "u1", "n1", t0.Add(2*time.Minute), time.Minute)
				if !stale {
					t.Fatal("stale claim not reclaimable")
				}
				_ = s.FinishNotification(ctx, "u1", "n1", model.NotificationSent)
				if sent, _ := s.ClaimNotification(ctx, "u1", "n1", t0.Add(time.Hour), time.Minute); sent {
					t.Fatal("sent notification reclaimed")
				}
				_, _ = s.ClaimNotification(ctx, "u1", "n2", t0, time.Minute)
				_ = s.FinishNotification(ctx, "u1", "n2", model.NotificationFailed)
				if retry, _ := s.ClaimNotification(ctx, "u1", "n2", t0, time.Minute); !retry {
					t.Fatal("failed notification not retryable")
				}
			})

			t.Run("outbox lease and publish", func(t *testing.T) {
				var all []model.OutboxRecord
				for {
					batch, err := s.ClaimOutbox(ctx, 3, time.Minute, t0)
					if err != nil {
						t.Fatal(err)
					}
					if len(batch) == 0 {
						break
					}
					all = append(all, batch...)
				}
				if len(all) != 3 { // one inbound, one winning decision, one rejection: losers enqueue nothing
					t.Fatalf("expected the earlier events, got %d", len(all))
				}
				if again, _ := s.ClaimOutbox(ctx, 100, time.Minute, t0.Add(30*time.Second)); len(again) != 0 {
					t.Fatalf("leased rows re-claimed before lease end: %d", len(again))
				}
				ids := []int64{all[0].ID}
				_ = s.MarkPublished(ctx, ids)
				after, _ := s.ClaimOutbox(ctx, 100, time.Minute, t0.Add(2*time.Minute))
				if len(after) != len(all)-1 {
					t.Fatalf("after lease expiry got %d want %d", len(after), len(all)-1)
				}
				for _, r := range after {
					if r.ID == all[0].ID {
						t.Fatal("published row re-claimed")
					}
				}
			})

			t.Run("google credentials", func(t *testing.T) {
				c := model.GoogleCredential{Subject: "u1", SealedRefresh: "v1.k.x", KeyID: "k", Scopes: "gmail.readonly", UpdatedAt: t0}
				_ = s.PutGoogleCredential(ctx, c)
				c.SealedRefresh = "v1.k.y"
				_ = s.PutGoogleCredential(ctx, c)
				got, err := s.GetGoogleCredential(ctx, "u1")
				if err != nil || got.SealedRefresh != "v1.k.y" {
					t.Fatalf("%+v %v", got, err)
				}
			})

			if err := s.Purge(ctx, t0.Add(48*time.Hour)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
