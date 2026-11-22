package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/epachayan/agentic-mandate/gateway/internal/model"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Postgres is the production Store.
type Postgres struct{ pool *pgxpool.Pool }

// OpenPostgres connects with a pgx pool. The DSN should set sslmode=verify-full in production.
func OpenPostgres(ctx context.Context, dsn string, maxConns int32) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if maxConns > 0 {
		cfg.MaxConns = maxConns
	}
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &Postgres{pool: pool}, nil
}

// Close releases the pool.
func (p *Postgres) Close() { p.pool.Close() }

// Migrate applies embedded migrations in order, once, under a session advisory lock so that
// concurrently starting replicas (or a migration Job) do not race.
func (p *Postgres) Migrate(ctx context.Context) error {
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	const lockKey = 7_311_942_001 // arbitrary, unique to this service
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, lockKey); err != nil {
		return err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, lockKey) //nolint:errcheck
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	names, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		version := strings.TrimSuffix(strings.TrimPrefix(name, "migrations/"), ".sql")
		var exists bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		sqlText, err := migrationFS.ReadFile(name)
		if err != nil {
			return err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sqlText)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("migration %s: %w", version, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, version); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (p *Postgres) inTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

func enqueue(ctx context.Context, tx pgx.Tx, rec model.OutboxRecord) error {
	_, err := tx.Exec(ctx, `INSERT INTO outbox (nats_subject, msg_id, payload) VALUES ($1, $2, $3)`, rec.Subject, rec.MsgID, rec.Payload)
	return err
}

func touchWindow(ctx context.Context, tx pgx.Tx, waID string, at time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO service_windows (wa_id, last_inbound_at) VALUES ($1, $2)
		ON CONFLICT (wa_id) DO UPDATE SET last_inbound_at = GREATEST(service_windows.last_inbound_at, EXCLUDED.last_inbound_at)`, waID, at)
	return err
}

func insertInbound(ctx context.Context, tx pgx.Tx, messageID, waID string, at time.Time) error {
	tag, err := tx.Exec(ctx, `INSERT INTO inbound_messages (message_id, wa_id, received_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, messageID, waID, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return model.ErrDuplicate
	}
	return nil
}

// RecordInbound implements model.InboundStore.
func (p *Postgres) RecordInbound(ctx context.Context, messageID, waID string, at time.Time, evt *model.OutboxRecord) error {
	return p.inTx(ctx, func(tx pgx.Tx) error {
		if err := insertInbound(ctx, tx, messageID, waID, at); err != nil {
			return err
		}
		if err := touchWindow(ctx, tx, waID, at); err != nil {
			return err
		}
		if evt != nil {
			return enqueue(ctx, tx, *evt)
		}
		return nil
	})
}

// LastInbound implements model.InboundStore.
func (p *Postgres) LastInbound(ctx context.Context, waID string) (time.Time, error) {
	var t time.Time
	err := p.pool.QueryRow(ctx, `SELECT last_inbound_at FROM service_windows WHERE wa_id = $1`, waID).Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, model.ErrNotFound
	}
	return t, err
}

const approvalCols = `id, subject, wa_id, correlation_id, intent, intent_hash, display, status, idempotency_key, created_at, expires_at, prompt_sent_at, decided_at, COALESCE(decision_msg_id, '')`

func scanApproval(row pgx.Row) (model.Approval, error) {
	var a model.Approval
	var intentRaw, displayRaw []byte
	var status string
	err := row.Scan(&a.ID, &a.Subject, &a.WaID, &a.CorrelationID, &intentRaw, &a.IntentHash, &displayRaw, &status,
		&a.IdempotencyKey, &a.CreatedAt, &a.ExpiresAt, &a.PromptSentAt, &a.DecidedAt, &a.DecisionMsgID)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, model.ErrNotFound
	}
	if err != nil {
		return a, err
	}
	a.Status = model.ApprovalStatus(status)
	if err := json.Unmarshal(intentRaw, &a.Intent); err != nil {
		return a, err
	}
	return a, json.Unmarshal(displayRaw, &a.Display)
}

// CreateApproval implements model.ApprovalStore.
func (p *Postgres) CreateApproval(ctx context.Context, a model.Approval) (model.Approval, bool, error) {
	intentRaw, _ := json.Marshal(a.Intent)
	displayRaw, _ := json.Marshal(a.Display)
	tag, err := p.pool.Exec(ctx, `INSERT INTO approvals (id, subject, wa_id, correlation_id, intent, intent_hash, display, status, idempotency_key, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',$8,$9,$10) ON CONFLICT (subject, idempotency_key) DO NOTHING`,
		a.ID, a.Subject, a.WaID, a.CorrelationID, intentRaw, a.IntentHash, displayRaw, a.IdempotencyKey, a.CreatedAt, a.ExpiresAt)
	if err != nil {
		return model.Approval{}, false, err
	}
	if tag.RowsAffected() == 1 {
		return a, true, nil
	}
	existing, err := scanApproval(p.pool.QueryRow(ctx, `SELECT `+approvalCols+` FROM approvals WHERE subject = $1 AND idempotency_key = $2`, a.Subject, a.IdempotencyKey))
	if err != nil {
		return model.Approval{}, false, err
	}
	if existing.IntentHash != a.IntentHash || existing.CorrelationID != a.CorrelationID {
		return model.Approval{}, false, model.ErrConflict
	}
	return existing, false, nil
}

// GetApproval implements model.ApprovalStore.
func (p *Postgres) GetApproval(ctx context.Context, id string) (model.Approval, error) {
	return scanApproval(p.pool.QueryRow(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id = $1`, id))
}

// MarkPromptSent implements model.ApprovalStore.
func (p *Postgres) MarkPromptSent(ctx context.Context, id string, at time.Time) error {
	tag, err := p.pool.Exec(ctx, `UPDATE approvals SET prompt_sent_at = $2 WHERE id = $1`, id, at)
	if err == nil && tag.RowsAffected() == 0 {
		return model.ErrNotFound
	}
	return err
}

// DecideApproval implements model.ApprovalStore.
func (p *Postgres) DecideApproval(ctx context.Context, id string, to model.ApprovalStatus, at time.Time, inboundMsgID string, evt model.OutboxRecord) error {
	return p.inTx(ctx, func(tx pgx.Tx) error {
		var waID string
		err := tx.QueryRow(ctx, `UPDATE approvals SET status = $2, decided_at = $3, decision_msg_id = NULLIF($4, '')
			WHERE id = $1 AND status = 'pending' RETURNING wa_id`, id, string(to), at, inboundMsgID).Scan(&waID)
		if errors.Is(err, pgx.ErrNoRows) {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM approvals WHERE id = $1)`, id).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return model.ErrNotFound
			}
			if inboundMsgID != "" {
				// Distinguish a webhook redelivery from a genuinely late second reply.
				var seen bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM inbound_messages WHERE message_id = $1)`, inboundMsgID).Scan(&seen); err != nil {
					return err
				}
				if seen {
					return model.ErrDuplicate
				}
			}
			return model.ErrConflict
		}
		if err != nil {
			return err
		}
		if inboundMsgID != "" {
			if err := insertInbound(ctx, tx, inboundMsgID, waID, at); err != nil {
				return err
			}
			if err := touchWindow(ctx, tx, waID, at); err != nil {
				return err
			}
		}
		return enqueue(ctx, tx, evt)
	})
}

// DueForExpiry implements model.ApprovalStore.
func (p *Postgres) DueForExpiry(ctx context.Context, now time.Time, limit int) ([]model.Approval, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+approvalCols+` FROM approvals WHERE status = 'pending' AND expires_at <= $1 ORDER BY expires_at LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// PutGoogleCredential implements model.CredentialStore.
func (p *Postgres) PutGoogleCredential(ctx context.Context, c model.GoogleCredential) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO google_credentials (subject, sealed_refresh, key_id, scopes, updated_at) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (subject) DO UPDATE SET sealed_refresh = EXCLUDED.sealed_refresh, key_id = EXCLUDED.key_id, scopes = EXCLUDED.scopes, updated_at = EXCLUDED.updated_at`,
		c.Subject, c.SealedRefresh, c.KeyID, c.Scopes, c.UpdatedAt)
	return err
}

// GetGoogleCredential implements model.CredentialStore.
func (p *Postgres) GetGoogleCredential(ctx context.Context, subject string) (model.GoogleCredential, error) {
	var c model.GoogleCredential
	err := p.pool.QueryRow(ctx, `SELECT subject, sealed_refresh, key_id, scopes, updated_at FROM google_credentials WHERE subject = $1`, subject).
		Scan(&c.Subject, &c.SealedRefresh, &c.KeyID, &c.Scopes, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, model.ErrNotFound
	}
	return c, err
}

// PutOAuthState implements model.CredentialStore.
func (p *Postgres) PutOAuthState(ctx context.Context, s model.OAuthState) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO oauth_states (state, subject, verifier, expires_at) VALUES ($1,$2,$3,$4)`, s.State, s.Subject, s.Verifier, s.ExpiresAt)
	return err
}

// TakeOAuthState implements model.CredentialStore.
func (p *Postgres) TakeOAuthState(ctx context.Context, state string, now time.Time) (model.OAuthState, error) {
	var s model.OAuthState
	err := p.pool.QueryRow(ctx, `DELETE FROM oauth_states WHERE state = $1 RETURNING state, subject, verifier, expires_at`, state).
		Scan(&s.State, &s.Subject, &s.Verifier, &s.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !s.ExpiresAt.After(now)) {
		return model.OAuthState{}, model.ErrNotFound
	}
	return s, err
}

// ClaimNotification implements model.NotificationStore.
func (p *Postgres) ClaimNotification(ctx context.Context, subject, key string, now time.Time, staleAfter time.Duration) (bool, error) {
	tag, err := p.pool.Exec(ctx, `INSERT INTO notifications (subject, idempotency_key, status, updated_at) VALUES ($1, $2, 'sending', $3)
		ON CONFLICT (subject, idempotency_key) DO UPDATE SET status = 'sending', updated_at = EXCLUDED.updated_at
		WHERE notifications.status = 'failed' OR (notifications.status = 'sending' AND notifications.updated_at < $4)`,
		subject, key, now, now.Add(-staleAfter))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// FinishNotification implements model.NotificationStore.
func (p *Postgres) FinishNotification(ctx context.Context, subject, key string, status model.NotificationStatus) error {
	_, err := p.pool.Exec(ctx, `UPDATE notifications SET status = $3, updated_at = now() WHERE subject = $1 AND idempotency_key = $2`, subject, key, string(status))
	return err
}

// ClaimOutbox implements model.OutboxQueue.
func (p *Postgres) ClaimOutbox(ctx context.Context, limit int, lease time.Duration, now time.Time) ([]model.OutboxRecord, error) {
	rows, err := p.pool.Query(ctx, `UPDATE outbox SET locked_until = $3
		WHERE id IN (SELECT id FROM outbox WHERE published_at IS NULL AND (locked_until IS NULL OR locked_until < $2)
		             ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED)
		RETURNING id, nats_subject, msg_id, payload`, limit, now, now.Add(lease))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.OutboxRecord
	for rows.Next() {
		var r model.OutboxRecord
		if err := rows.Scan(&r.ID, &r.Subject, &r.MsgID, &r.Payload); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, rows.Err()
}

// MarkPublished implements model.OutboxQueue.
func (p *Postgres) MarkPublished(ctx context.Context, ids []int64) error {
	_, err := p.pool.Exec(ctx, `UPDATE outbox SET published_at = now(), locked_until = NULL WHERE id = ANY($1)`, ids)
	return err
}

// Purge implements model.Store.
func (p *Postgres) Purge(ctx context.Context, before time.Time) error {
	return p.inTx(ctx, func(tx pgx.Tx) error {
		for _, q := range []string{
			`DELETE FROM inbound_messages WHERE received_at < $1`,
			`DELETE FROM outbox WHERE published_at IS NOT NULL AND published_at < $1`,
			`DELETE FROM approvals WHERE status <> 'pending' AND decided_at < $1`,
			`DELETE FROM oauth_states WHERE expires_at < $1`,
			`DELETE FROM notifications WHERE updated_at < $1`,
		} {
			if _, err := tx.Exec(ctx, q, before); err != nil {
				return err
			}
		}
		return nil
	})
}

// Ping implements model.Store.
func (p *Postgres) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

// IsUniqueViolation reports a Postgres unique-constraint error.
func IsUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}
