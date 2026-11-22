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
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// auditLock serialises appends to the hash chain (transaction-scoped advisory lock).
const auditLock = 7_311_942_101

// Postgres is the production Store.
type Postgres struct {
	pool *pgxpool.Pool

	// afterRevokedNumber, when set (tests only), runs between the two reads of Revoked.
	afterRevokedNumber func()
}

// OpenPostgres connects with a pgx pool. Use sslmode=verify-full in production.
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

// Migrate applies embedded migrations once, under a session advisory lock (as the gateway does).
func (p *Postgres) Migrate(ctx context.Context) error {
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	const lockKey = 7_311_942_100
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
	return p.backfillMerkle(ctx)
}

// backfillMerkle adds the Merkle nodes of audit rows that have none (rows written before migration
// 0003). Idempotent: it starts after the last leaf already stored.
func (p *Postgres) backfillMerkle(ctx context.Context) error {
	return p.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditLock); err != nil {
			return err
		}
		var leaves int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_merkle_nodes WHERE level = 0`).Scan(&leaves); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT seq, entry_hash FROM audit_log WHERE seq > $1 ORDER BY seq`, leaves)
		if err != nil {
			return err
		}
		type row struct {
			seq  int64
			hash []byte
		}
		var todo []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.seq, &r.hash); err != nil {
				rows.Close()
				return err
			}
			todo = append(todo, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, r := range todo {
			if r.seq != leaves+1 {
				return fmt.Errorf("audit merkle backfill: expected seq %d, found %d", leaves+1, r.seq)
			}
			if err := appendMerkle(ctx, tx, r.seq, r.hash); err != nil {
				return err
			}
			leaves++
		}
		return nil
	})
}

// appendMerkle writes the nodes completed by the leaf of entry seq (caller holds auditLock).
func appendMerkle(ctx context.Context, tx pgx.Tx, seq int64, entryHash []byte) error {
	nodes, err := audit.AppendNodes(seq-1, audit.LeafHash(entryHash), func(c audit.Coord) ([]byte, error) {
		var h []byte
		err := tx.QueryRow(ctx, `SELECT hash FROM audit_merkle_nodes WHERE level = $1 AND idx = $2`, int16(c.Level), c.Index).Scan(&h)
		return h, err
	})
	if err != nil {
		return fmt.Errorf("audit merkle: %w", err)
	}
	for c, h := range nodes {
		if _, err := tx.Exec(ctx, `INSERT INTO audit_merkle_nodes (level, idx, hash) VALUES ($1, $2, $3)`, int16(c.Level), c.Index, h); err != nil {
			return err
		}
	}
	return nil
}

// AuditNodes reads stored Merkle nodes; absent coordinates are absent from the result.
func (p *Postgres) AuditNodes(ctx context.Context, coords []audit.Coord) (map[audit.Coord][]byte, error) {
	out := make(map[audit.Coord][]byte, len(coords))
	if len(coords) == 0 {
		return out, nil
	}
	levels := make([]int16, len(coords))
	idxs := make([]int64, len(coords))
	for i, c := range coords {
		levels[i], idxs[i] = int16(c.Level), c.Index
	}
	rows, err := p.pool.Query(ctx, `SELECT n.level, n.idx, n.hash FROM audit_merkle_nodes n
		JOIN unnest($1::smallint[], $2::bigint[]) AS q(level, idx) ON n.level = q.level AND n.idx = q.idx`, levels, idxs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var level int16
		var idx int64
		var h []byte
		if err := rows.Scan(&level, &idx, &h); err != nil {
			return nil, err
		}
		out[audit.Coord{Level: uint8(level), Index: idx}] = h
	}
	return out, rows.Err()
}

func (p *Postgres) tx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func appendAudit(ctx context.Context, tx pgx.Tx, e audit.Entry) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditLock); err != nil {
		return err
	}
	var seq int64
	prev := audit.Genesis
	err := tx.QueryRow(ctx, `SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	audit.Chain(seq, prev, &e)
	detail, err := json.Marshal(nonNil(e.Detail))
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO audit_log (seq, at, action, outcome, workload, client_id, sub, run_id, serial, detail, prev_hash, entry_hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		e.Seq, e.At, e.Action, e.Outcome, e.Workload, e.ClientID, e.Sub, e.RunID, e.Serial, detail, e.PrevHash, e.Hash); err != nil {
		return err
	}
	return appendMerkle(ctx, tx, e.Seq, e.Hash)
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func putIdem(ctx context.Context, tx pgx.Tx, idem IdempotencyRecord) error {
	tag, err := tx.Exec(ctx, `INSERT INTO idempotency (workload, key, fingerprint, status, body) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (workload, key) DO NOTHING`, idem.Workload, idem.Key, idem.Fingerprint, idem.Status, idem.Body)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// The insert waited for any concurrent holder of the key to commit; read what it stored.
		old := IdempotencyRecord{Workload: idem.Workload, Key: idem.Key}
		if err := tx.QueryRow(ctx, `SELECT fingerprint, status, body FROM idempotency WHERE workload = $1 AND key = $2`,
			idem.Workload, idem.Key).Scan(&old.Fingerprint, &old.Status, &old.Body); err != nil {
			return err
		}
		if old.Fingerprint != idem.Fingerprint {
			return ErrIdempotencyConflict
		}
		return &ReplayError{Record: old} // the same request committed first (CXR-02)
	}
	return nil
}

// Idempotency implements IdempotencyStore.
func (p *Postgres) Idempotency(ctx context.Context, workload, key string) (*IdempotencyRecord, error) {
	var r IdempotencyRecord
	err := p.pool.QueryRow(ctx, `SELECT workload, key, fingerprint, status, body FROM idempotency WHERE workload = $1 AND key = $2`,
		workload, key).Scan(&r.Workload, &r.Key, &r.Fingerprint, &r.Status, &r.Body)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// Issue implements CertificateStore.
func (p *Postgres) Issue(ctx context.Context, c Certificate, idem IdempotencyRecord, e audit.Entry) error {
	return p.tx(ctx, func(tx pgx.Tx) error {
		// Shared lock on the revocation state: a concurrent Revoke (exclusive) either commits first,
		// and its block or revoked parent is seen below, or waits for this insert and then finds
		// the certificate when it resolves its targets (CXR-01).
		if _, err := tx.Exec(ctx, `SELECT number FROM revocation_state WHERE id = 1 FOR SHARE`); err != nil {
			return err
		}
		var blocked bool
		if err := tx.QueryRow(ctx, blockedSQL, c.Subject, c.Workload, c.IssuedAt).Scan(&blocked); err != nil {
			return err
		}
		if blocked {
			return ErrBlocked
		}
		if c.ParentSerial != "" {
			var revoked bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM revoked_serials WHERE serial = $1)`, c.ParentSerial).Scan(&revoked); err != nil {
				return err
			}
			if revoked {
				return ErrParentRevoked
			}
		}
		if err := putIdem(ctx, tx, idem); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO certificates (serial, kind, sub, workload, run_id, parent_serial, issued_at, not_after, der)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, c.Serial, c.Kind, c.Subject, c.Workload, c.RunID, c.ParentSerial, c.IssuedAt, c.NotAfter, c.DER); err != nil {
			return err
		}
		return appendAudit(ctx, tx, e)
	})
}

// Deny implements AuditLog.
func (p *Postgres) Deny(ctx context.Context, e audit.Entry) error {
	return p.tx(ctx, func(tx pgx.Tx) error { return appendAudit(ctx, tx, e) })
}

const certCols = `serial, kind, sub, workload, run_id, parent_serial, issued_at, not_after, der`

func scanCert(row pgx.Row) (Certificate, error) {
	var c Certificate
	err := row.Scan(&c.Serial, &c.Kind, &c.Subject, &c.Workload, &c.RunID, &c.ParentSerial, &c.IssuedAt, &c.NotAfter, &c.DER)
	return c, err
}

// Certificate implements CertificateStore.
func (p *Postgres) Certificate(ctx context.Context, serial string) (*Certificate, error) {
	c, err := scanCert(p.pool.QueryRow(ctx, `SELECT `+certCols+` FROM certificates WHERE serial = $1`, serial))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &c, err
}

// Certs implements CertificateStore.
func (p *Postgres) Certs(ctx context.Context, by, value string, now time.Time) ([]Certificate, error) {
	col := map[string]string{BySerial: "serial", ByRunID: "run_id", BySub: "sub", ByWorkload: "workload", ByParent: "parent_serial"}[by]
	if col == "" {
		return nil, fmt.Errorf("unknown selector %q", by)
	}
	rows, err := p.pool.Query(ctx, `SELECT `+certCols+` FROM certificates WHERE `+col+` = $1 AND not_after > $2 ORDER BY serial`, value, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Certificate
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountPayments implements CertificateStore.
func (p *Postgres) CountPayments(ctx context.Context, runID string) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `SELECT count(*) FROM certificates WHERE run_id = $1 AND kind = 'payment'`, runID).Scan(&n)
	return n, err
}

// NextPayment implements CertificateStore.
func (p *Postgres) NextPayment(ctx context.Context, workload, runID string) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `INSERT INTO payment_slots (workload, run_id, n)
		VALUES ($1, $2, 1 + (SELECT count(*) FROM certificates WHERE workload = $1 AND run_id = $2 AND kind = 'payment'))
		ON CONFLICT (workload, run_id) DO UPDATE SET n = payment_slots.n + 1
		RETURNING n`, workload, runID).Scan(&n)
	return n, err
}

// Revoke implements RevocationStore.
func (p *Postgres) Revoke(ctx context.Context, r Revocation, serials []string, idem IdempotencyRecord, e audit.Entry,
	evt func(int64, []string) (Outbox, error)) (int64, error) {
	var number int64
	err := p.tx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT number FROM revocation_state WHERE id = 1 FOR UPDATE`).Scan(&number); err != nil {
			return err
		}
		all, err := resolve(ctx, tx, r, serials)
		if err != nil {
			return err
		}
		serials = all
		if r.Respond != nil {
			if idem.Body, err = r.Respond(all); err != nil {
				return err
			}
		}
		if err := putIdem(ctx, tx, idem); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO revocations (id, by, value, reason, at, block_until) VALUES ($1,$2,$3,$4,$5,$6)`,
			r.ID, r.By, r.Value, r.Reason, r.At, r.BlockUntil); err != nil {
			return err
		}
		var added []string
		for _, s := range serials {
			tag, err := tx.Exec(ctx, `INSERT INTO revoked_serials (serial, revocation_id, list_number) VALUES ($1,$2,$3) ON CONFLICT (serial) DO NOTHING`,
				s, r.ID, number+1)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				added = append(added, s)
			}
		}
		if len(added) > 0 {
			number++
			if _, err := tx.Exec(ctx, `UPDATE revocation_state SET number = $1 WHERE id = 1`, number); err != nil {
				return err
			}
			rec, err := evt(number, added)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO outbox (nats_subject, msg_id, payload) VALUES ($1,$2,$3)`, rec.Subject, rec.MsgID, rec.Payload); err != nil {
				return err
			}
		}
		return appendAudit(ctx, tx, e)
	})
	return number, err
}

// Revoked implements RevocationStore.
func (p *Postgres) Revoked(ctx context.Context, now time.Time, leeway time.Duration) ([]string, int64, error) {
	// One REPEATABLE READ snapshot for both reads, so the number always describes exactly the
	// serials returned with it (a revocation committed between the two reads cannot add a serial
	// under the old number).
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	var number int64
	if err := tx.QueryRow(ctx, `SELECT number FROM revocation_state WHERE id = 1`).Scan(&number); err != nil {
		return nil, 0, err
	}
	if p.afterRevokedNumber != nil {
		p.afterRevokedNumber()
	}
	rows, err := tx.Query(ctx, `SELECT r.serial FROM revoked_serials r LEFT JOIN certificates c ON c.serial = r.serial
		WHERE c.serial IS NULL OR c.not_after + $2::interval > $1 ORDER BY r.serial`, now, fmt.Sprintf("%d seconds", int(leeway.Seconds())))
	if err != nil {
		return nil, 0, err
	}
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return nil, 0, err
		}
		out = append(out, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, number, tx.Commit(ctx)
}

// IsRevoked implements RevocationStore.
func (p *Postgres) IsRevoked(ctx context.Context, serial string) (bool, error) {
	var ok bool
	err := p.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM revoked_serials WHERE serial = $1)`, serial).Scan(&ok)
	return ok, err
}

const blockedSQL = `SELECT EXISTS (SELECT 1 FROM revocations WHERE block_until > $3 AND
	((by = 'sub' AND value = $1) OR (by = 'workload' AND value = $2)))`

// Blocked implements RevocationStore.
func (p *Postgres) Blocked(ctx context.Context, sub, workload string, now time.Time) (bool, error) {
	var ok bool
	err := p.pool.QueryRow(ctx, blockedSQL, sub, workload, now).Scan(&ok)
	return ok, err
}

// resolve returns serials plus, when r.Since is set, every certificate matching r.By/r.Value (and
// the children of matching run certificates), read under the exclusive revocation lock (CXR-01).
func resolve(ctx context.Context, tx pgx.Tx, r Revocation, serials []string) ([]string, error) {
	set := map[string]bool{}
	for _, s := range serials {
		set[s] = true
	}
	if !r.Since.IsZero() {
		col := map[string]string{BySerial: "serial", ByRunID: "run_id", BySub: "sub", ByWorkload: "workload"}[r.By]
		if col == "" {
			return nil, fmt.Errorf("revoke: unknown selector %q", r.By)
		}
		rows, err := tx.Query(ctx, `WITH hit AS (
				SELECT serial, kind FROM certificates WHERE `+col+` = $1 AND not_after > $2 AND ($3 = '' OR workload = $3))
			SELECT serial FROM hit
			UNION SELECT c.serial FROM certificates c JOIN hit h ON c.parent_serial = h.serial
				WHERE h.kind = 'run' AND c.not_after > $2`, r.Value, r.Since, r.Workload)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return nil, err
			}
			set[s] = true
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

// Audit implements AuditLog.
func (p *Postgres) Audit(ctx context.Context) ([]audit.Entry, error) {
	return p.auditQuery(ctx, `SELECT seq, at, action, outcome, workload, client_id, sub, run_id, serial, detail, prev_hash, entry_hash
		FROM audit_log ORDER BY seq`)
}

// AuditFirstIssue implements AuditLog.
func (p *Postgres) AuditFirstIssue(ctx context.Context, serials []string) (int64, error) {
	var seq *int64
	err := p.pool.QueryRow(ctx, `SELECT min(seq) FROM audit_log WHERE action IN ('issue', 'renew') AND outcome = 'ok' AND serial = ANY($1)`, serials).Scan(&seq)
	if err != nil || seq == nil {
		return 0, err
	}
	return *seq, nil
}

// AuditFrom implements AuditLog.
func (p *Postgres) AuditFrom(ctx context.Context, from int64, limit int) ([]audit.Entry, error) {
	return p.auditQuery(ctx, `SELECT seq, at, action, outcome, workload, client_id, sub, run_id, serial, detail, prev_hash, entry_hash
		FROM audit_log WHERE seq >= $1 ORDER BY seq LIMIT $2`, from, limit+1)
}

func (p *Postgres) auditQuery(ctx context.Context, q string, args ...any) ([]audit.Entry, error) {
	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []audit.Entry
	for rows.Next() {
		var e audit.Entry
		var detail []byte
		if err := rows.Scan(&e.Seq, &e.At, &e.Action, &e.Outcome, &e.Workload, &e.ClientID, &e.Sub, &e.RunID, &e.Serial, &detail, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(detail, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditHead implements AuditLog.
func (p *Postgres) AuditHead(ctx context.Context) (int64, []byte, error) {
	var seq int64
	head := audit.Genesis
	err := p.pool.QueryRow(ctx, `SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &head)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, audit.Genesis, nil
	}
	return seq, head, err
}

// TamperAudit rewrites one stored entry's subject without fixing the chain (tests only).
func (p *Postgres) TamperAudit(seq int64, sub string) {
	_, _ = p.pool.Exec(context.Background(), `UPDATE audit_log SET sub = $2 WHERE seq = $1`, seq, sub)
}

// ClaimOutbox implements OutboxQueue.
func (p *Postgres) ClaimOutbox(ctx context.Context, limit int, lease time.Duration, now time.Time) ([]Outbox, error) {
	rows, err := p.pool.Query(ctx, `UPDATE outbox SET locked_until = $3
		WHERE id IN (SELECT id FROM outbox WHERE published_at IS NULL AND (locked_until IS NULL OR locked_until < $2)
		             ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED)
		RETURNING id, nats_subject, msg_id, payload`, limit, now, now.Add(lease))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Outbox
	for rows.Next() {
		var r Outbox
		if err := rows.Scan(&r.ID, &r.Subject, &r.MsgID, &r.Payload); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, rows.Err()
}

// MarkPublished implements OutboxQueue.
func (p *Postgres) MarkPublished(ctx context.Context, ids []int64) error {
	_, err := p.pool.Exec(ctx, `UPDATE outbox SET published_at = now(), locked_until = NULL WHERE id = ANY($1)`, ids)
	return err
}

// Ping implements Store.
func (p *Postgres) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }
