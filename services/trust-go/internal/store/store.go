// Package store persists issued certificates, idempotency records, revocations, blocks, the audit
// log and the outbox. Memory and Postgres implement one interface and pass one contract suite.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

// Certificate is an issued certificate.
type Certificate struct {
	Serial       string
	Kind         string
	Subject      string
	Workload     string
	RunID        string
	ParentSerial string
	IssuedAt     time.Time
	NotAfter     time.Time
	DER          []byte
}

// IdempotencyRecord is a stored response for an Idempotency-Key, scoped to the calling workload.
type IdempotencyRecord struct {
	Workload    string
	Key         string
	Fingerprint string
	Status      int
	Body        []byte
}

// Revocation is one accepted revocation request.
type Revocation struct {
	ID         string
	By         string // serial | run_id | sub | workload
	Value      string
	Reason     string
	At         time.Time
	BlockUntil *time.Time

	// Since, when set, makes the store resolve By/Value again inside the revocation's own lock:
	// every certificate matching the selector with not_after after Since, and the payment children
	// of every matching run certificate, is revoked too, so a certificate committed after the caller
	// resolved its targets cannot escape (CXR-01). Workload, when set, limits that resolution to one
	// workload (plain delegations:revoke). Respond, when set, builds the idempotent response body from
	// the final serial list. None of the three is stored.
	Since    time.Time
	Workload string
	Respond  func(serials []string) ([]byte, error)
}

// Outbox is a CloudEvent waiting for the relay.
type Outbox struct {
	ID      int64
	Subject string
	MsgID   string
	Payload []byte
}

// Selectors for Certs.
const (
	BySerial   = "serial"
	ByRunID    = "run_id"
	BySub      = "sub"
	ByWorkload = "workload"
	ByParent   = "parent"
)

// ErrNotFound is returned for an unknown serial.
var ErrNotFound = errors.New("not found")

// ErrBlocked is returned by Issue when the certificate's sub or workload is blocked at its IssuedAt.
var ErrBlocked = errors.New("principal blocked by an operator revocation")

// ErrParentRevoked is returned by Issue when the certificate's parent is revoked.
var ErrParentRevoked = errors.New("parent certificate revoked")

// ReplayError is returned by Issue and Revoke when the key already holds the same fingerprint:
// another request with the same key and body committed first, and Idem is its stored response.
type ReplayError struct{ Record IdempotencyRecord }

func (e *ReplayError) Error() string { return "idempotent replay of " + e.Record.Key }

// ErrIdempotencyConflict is returned when the key already holds another fingerprint.
var ErrIdempotencyConflict = errors.New("idempotency key already used with another request")

// Store is the whole persistence contract, implemented by Memory and Postgres and checked by one
// contract suite. Consumers depend on the smallest role interface they need.
type Store interface {
	CertificateStore
	IdempotencyStore
	RevocationStore
	AuditLog
	OutboxQueue
	// Ping checks the store is usable.
	Ping(ctx context.Context) error
}

// CertificateStore holds issued certificates.
type CertificateStore interface {
	// Issue stores the certificate, its idempotency record and an audit entry atomically. Under the
	// same lock as Revoke it refuses a blocked sub or workload (ErrBlocked, at c.IssuedAt) and a
	// revoked parent (ErrParentRevoked).
	Issue(ctx context.Context, c Certificate, record IdempotencyRecord, e audit.Entry) error
	// Certificate returns one certificate by serial, or ErrNotFound.
	Certificate(ctx context.Context, serial string) (*Certificate, error)
	// Certs returns unexpired certificates (not_after after now) matching by = value.
	Certs(ctx context.Context, by, value string, now time.Time) ([]Certificate, error)
	// CountPayments counts the payment certificates ever issued for a run.
	CountPayments(ctx context.Context, runID string) (int, error)
	// NextPayment atomically allocates the next payment number (1, 2, ...) for a workload's run;
	// the SAN suffix /pay/<n> and the 999 cap use it (CXR-17). Numbers are never reused.
	NextPayment(ctx context.Context, workload, runID string) (int, error)
}

// IdempotencyStore reads stored responses. Issue and Revoke write them in their own transactions.
type IdempotencyStore interface {
	// Idempotency returns the stored record for (workload, key), or nil.
	Idempotency(ctx context.Context, workload, key string) (*IdempotencyRecord, error)
}

// RevocationStore holds revocations and operator blocks (the kill switch).
type RevocationStore interface {
	// Revoke records the revocation, the serials not yet revoked, an optional block, the
	// idempotency record, an audit entry and, when at least one serial is newly revoked, the outbox
	// event built by evt from the new list number, atomically. It returns the list number after the change.
	Revoke(ctx context.Context, r Revocation, serials []string, record IdempotencyRecord, e audit.Entry,
		evt func(listNumber int64, added []string) (Outbox, error)) (int64, error)
	// Revoked returns the revoked serials of certificates with not_after + leeway after now, and the list number.
	Revoked(ctx context.Context, now time.Time, leeway time.Duration) ([]string, int64, error)
	// IsRevoked reports whether serial is revoked.
	IsRevoked(ctx context.Context, serial string) (bool, error)
	// Blocked reports whether sub or workload has a block that lasts past now.
	Blocked(ctx context.Context, sub, workload string, now time.Time) (bool, error)
}

// AuditLog is the hash-chained audit log and its Merkle tree (ADR D26).
type AuditLog interface {
	// Deny appends an audit entry for a refused request.
	Deny(ctx context.Context, e audit.Entry) error
	// Audit returns the whole log in order (for verification and tests).
	Audit(ctx context.Context) ([]audit.Entry, error)
	// AuditHead returns the last sequence number and hash.
	AuditHead(ctx context.Context) (int64, []byte, error)
	// AuditFirstIssue returns the lowest seq of an ok issue or renew entry for any of serials (0 if
	// none). A renewal issues a new certificate, so it is that certificate's issuance.
	AuditFirstIssue(ctx context.Context, serials []string) (int64, error)
	// AuditFrom returns the entries with seq >= from, in order, at most limit+1 of them.
	AuditFrom(ctx context.Context, from int64, limit int) ([]audit.Entry, error)
	// AuditNodes returns the stored Merkle nodes among coords; a node is stored in the same
	// transaction as the entry that completes it and never changes.
	AuditNodes(ctx context.Context, coords []audit.Coord) (map[audit.Coord][]byte, error)
}

// OutboxQueue is the transactional outbox the relay drains to NATS.
type OutboxQueue interface {
	// ClaimOutbox leases up to limit unpublished records.
	ClaimOutbox(ctx context.Context, limit int, lease time.Duration, now time.Time) ([]Outbox, error)
	// MarkPublished marks records as published.
	MarkPublished(ctx context.Context, ids []int64) error
}
