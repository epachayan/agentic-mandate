// Package model holds the gateway's persistent types and the storage contract.
package model

import (
	"context"
	"errors"
	"time"

	"github.com/epachayan/agentic-mandate/gateway/internal/canon"
)

// ApprovalStatus is the lifecycle of an approval request. Only pending -> one terminal state.
type ApprovalStatus string

// Approval states.
const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalRejected ApprovalStatus = "rejected"
	ApprovalExpired  ApprovalStatus = "expired"
)

// Display is what the user sees in the approval prompt. It is supplied by the orchestrator from
// the bank agent's payee registry and never affects what is hashed or executed.
type Display struct {
	PayeeName     string `json:"payee_name"`
	MaskedAccount string `json:"masked_account"`
}

// Approval is one request for a human decision on one intent.
type Approval struct {
	ID             string
	Subject        string
	WaID           string // bound from the access token's phone_number, never from the body
	CorrelationID  string
	Intent         canon.Intent
	IntentHash     string
	Display        Display
	Status         ApprovalStatus
	IdempotencyKey string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	PromptSentAt   *time.Time
	DecidedAt      *time.Time
	DecisionMsgID  string
}

// OutboxRecord is an event waiting to be published.
type OutboxRecord struct {
	ID      int64
	Subject string // NATS subject
	MsgID   string // CloudEvent id, used as Nats-Msg-Id
	Payload []byte
}

// GoogleCredential is a user's Gmail connection.
type GoogleCredential struct {
	Subject       string
	SealedRefresh string // keyring ciphertext
	KeyID         string
	Scopes        string
	UpdatedAt     time.Time
}

// OAuthState is a pending authorisation-code flow (single use).
type OAuthState struct {
	State     string
	Subject   string
	Verifier  string
	ExpiresAt time.Time
}

// NotificationStatus tracks idempotent outbound notifications.
type NotificationStatus string

// Notification states.
const (
	NotificationSending NotificationStatus = "sending"
	NotificationSent    NotificationStatus = "sent"
	NotificationFailed  NotificationStatus = "failed"
)

// Store errors.
var (
	ErrNotFound  = errors.New("not found") // no such row, or it expired
	ErrConflict  = errors.New("conflict")  // the row is in another state, or a replay differs
	ErrDuplicate = errors.New("duplicate") // the inbound message id was seen before
)

// Store is everything the gateway persists, implemented by store.Memory and store.Postgres and
// checked by one contract suite. Every method that both changes state and emits an event does so in
// one transaction, so an event is published if and only if the change committed. Consumers depend
// on the smallest role interface they need.
type Store interface {
	InboundStore
	ApprovalStore
	CredentialStore
	NotificationStore
	OutboxQueue
	// Purge removes dedupe rows, published outbox rows and decided approvals older than before.
	Purge(ctx context.Context, before time.Time) error
	// Ping checks the store is usable.
	Ping(ctx context.Context) error
}

// InboundStore deduplicates inbound channel messages and tracks the WhatsApp service window.
type InboundStore interface {
	// RecordInbound dedupes an inbound channel message by id, refreshes the 24 h service window
	// for waID and, when evt is non-nil, enqueues it. Returns ErrDuplicate on redelivery.
	RecordInbound(ctx context.Context, messageID, waID string, at time.Time, evt *OutboxRecord) error
	// LastInbound returns when waID last wrote to us (the start of its service window).
	LastInbound(ctx context.Context, waID string) (time.Time, error)
}

// ApprovalStore holds approval requests and their decisions.
type ApprovalStore interface {
	// CreateApproval is idempotent on (subject, idempotency key): a replay returns the stored row
	// and created=false. A replay with a different intent hash is ErrConflict.
	CreateApproval(ctx context.Context, a Approval) (stored Approval, created bool, err error)
	// GetApproval returns one approval, or ErrNotFound.
	GetApproval(ctx context.Context, id string) (Approval, error)
	// MarkPromptSent records that the WhatsApp prompt went out.
	MarkPromptSent(ctx context.Context, id string, at time.Time) error
	// DecideApproval moves a pending approval to a terminal state and enqueues evt, atomically.
	// inboundMsgID (may be empty) is recorded for dedupe in the same transaction.
	// ErrConflict if the approval is no longer pending; ErrDuplicate if inboundMsgID was seen.
	DecideApproval(ctx context.Context, id string, to ApprovalStatus, at time.Time, inboundMsgID string, evt OutboxRecord) error
	// DueForExpiry returns up to limit pending approvals whose expiry has passed.
	DueForExpiry(ctx context.Context, now time.Time, limit int) ([]Approval, error)
}

// CredentialStore holds sealed Gmail credentials and pending OAuth flows.
type CredentialStore interface {
	// PutGoogleCredential stores or replaces a user's sealed credential.
	PutGoogleCredential(ctx context.Context, c GoogleCredential) error
	// GetGoogleCredential returns a user's credential, or ErrNotFound.
	GetGoogleCredential(ctx context.Context, subject string) (GoogleCredential, error)
	// PutOAuthState records a pending authorisation-code flow.
	PutOAuthState(ctx context.Context, s OAuthState) error
	// TakeOAuthState returns and deletes a state; ErrNotFound if absent or expired.
	TakeOAuthState(ctx context.Context, state string, now time.Time) (OAuthState, error)
}

// NotificationStore makes outbound notifications idempotent.
type NotificationStore interface {
	// ClaimNotification returns true if the caller should send (no record, failed, or a stale
	// "sending" claim older than staleAfter).
	ClaimNotification(ctx context.Context, subject, key string, now time.Time, staleAfter time.Duration) (bool, error)
	// FinishNotification records the outcome of a claimed notification.
	FinishNotification(ctx context.Context, subject, key string, status NotificationStatus) error
}

// OutboxQueue is the transactional outbox the relay drains to NATS.
type OutboxQueue interface {
	// ClaimOutbox leases up to limit unpublished records (SKIP LOCKED in Postgres), so several
	// replicas can relay concurrently without double work.
	ClaimOutbox(ctx context.Context, limit int, lease time.Duration, now time.Time) ([]OutboxRecord, error)
	// MarkPublished marks records as published.
	MarkPublished(ctx context.Context, ids []int64) error
}
