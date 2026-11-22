// Package store implements model.Store for PostgreSQL (production) and in memory (tests).
package store

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/epachayan/agentic-mandate/gateway/internal/model"
)

// Memory is a goroutine-safe in-memory Store with the same semantics as Postgres. It exists so
// unit tests run without a database; the Postgres implementation is held to the same behaviour
// by store_contract_test.go.
type Memory struct {
	mu            sync.Mutex
	inbound       map[string]time.Time
	windows       map[string]time.Time
	approvals     map[string]model.Approval
	byIdem        map[string]string
	creds         map[string]model.GoogleCredential
	states        map[string]model.OAuthState
	notifications map[string]memNotif
	outbox        []memOutbox
	nextID        int64
}

type memNotif struct {
	status  model.NotificationStatus
	updated time.Time
}

type memOutbox struct {
	rec         model.OutboxRecord
	published   bool
	lockedUntil time.Time
	createdAt   time.Time
}

// NewMemory returns an empty store.
func NewMemory() *Memory {
	return &Memory{
		inbound: map[string]time.Time{}, windows: map[string]time.Time{}, approvals: map[string]model.Approval{},
		byIdem: map[string]string{}, creds: map[string]model.GoogleCredential{}, states: map[string]model.OAuthState{},
		notifications: map[string]memNotif{},
	}
}

func (m *Memory) enqueueLocked(rec model.OutboxRecord, now time.Time) {
	m.nextID++
	rec.ID = m.nextID
	m.outbox = append(m.outbox, memOutbox{rec: rec, createdAt: now})
}

// RecordInbound implements model.InboundStore.
func (m *Memory) RecordInbound(_ context.Context, messageID, waID string, at time.Time, evt *model.OutboxRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, seen := m.inbound[messageID]; seen {
		return model.ErrDuplicate
	}
	m.inbound[messageID] = at
	if at.After(m.windows[waID]) {
		m.windows[waID] = at
	}
	if evt != nil {
		m.enqueueLocked(*evt, at)
	}
	return nil
}

// LastInbound implements model.InboundStore.
func (m *Memory) LastInbound(_ context.Context, waID string) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.windows[waID]
	if !ok {
		return time.Time{}, model.ErrNotFound
	}
	return t, nil
}

// CreateApproval implements model.ApprovalStore.
func (m *Memory) CreateApproval(_ context.Context, a model.Approval) (model.Approval, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := a.Subject + "\x00" + a.IdempotencyKey
	if id, ok := m.byIdem[key]; ok {
		existing := m.approvals[id]
		if existing.IntentHash != a.IntentHash || existing.CorrelationID != a.CorrelationID {
			return model.Approval{}, false, model.ErrConflict
		}
		return existing, false, nil
	}
	m.approvals[a.ID] = a
	m.byIdem[key] = a.ID
	return a, true, nil
}

// GetApproval implements model.ApprovalStore.
func (m *Memory) GetApproval(_ context.Context, id string) (model.Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.approvals[id]
	if !ok {
		return model.Approval{}, model.ErrNotFound
	}
	return a, nil
}

// MarkPromptSent implements model.ApprovalStore.
func (m *Memory) MarkPromptSent(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.approvals[id]
	if !ok {
		return model.ErrNotFound
	}
	a.PromptSentAt = &at
	m.approvals[id] = a
	return nil
}

// DecideApproval implements model.ApprovalStore.
func (m *Memory) DecideApproval(_ context.Context, id string, to model.ApprovalStatus, at time.Time, inboundMsgID string, evt model.OutboxRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if inboundMsgID != "" {
		if _, seen := m.inbound[inboundMsgID]; seen {
			return model.ErrDuplicate
		}
	}
	a, ok := m.approvals[id]
	if !ok {
		return model.ErrNotFound
	}
	if a.Status != model.ApprovalPending {
		return model.ErrConflict
	}
	a.Status, a.DecidedAt, a.DecisionMsgID = to, &at, inboundMsgID
	m.approvals[id] = a
	if inboundMsgID != "" {
		m.inbound[inboundMsgID] = at
		if at.After(m.windows[a.WaID]) {
			m.windows[a.WaID] = at
		}
	}
	m.enqueueLocked(evt, at)
	return nil
}

// DueForExpiry implements model.ApprovalStore.
func (m *Memory) DueForExpiry(_ context.Context, now time.Time, limit int) ([]model.Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.Approval
	for _, a := range m.approvals {
		if a.Status == model.ApprovalPending && !a.ExpiresAt.After(now) {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExpiresAt.Before(out[j].ExpiresAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// PutGoogleCredential implements model.CredentialStore.
func (m *Memory) PutGoogleCredential(_ context.Context, c model.GoogleCredential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.creds[c.Subject] = c
	return nil
}

// GetGoogleCredential implements model.CredentialStore.
func (m *Memory) GetGoogleCredential(_ context.Context, subject string) (model.GoogleCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[subject]
	if !ok {
		return model.GoogleCredential{}, model.ErrNotFound
	}
	return c, nil
}

// PutOAuthState implements model.CredentialStore.
func (m *Memory) PutOAuthState(_ context.Context, s model.OAuthState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[s.State] = s
	return nil
}

// TakeOAuthState implements model.CredentialStore.
func (m *Memory) TakeOAuthState(_ context.Context, state string, now time.Time) (model.OAuthState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.states[state]
	delete(m.states, state)
	if !ok || !s.ExpiresAt.After(now) {
		return model.OAuthState{}, model.ErrNotFound
	}
	return s, nil
}

// ClaimNotification implements model.NotificationStore.
func (m *Memory) ClaimNotification(_ context.Context, subject, key string, now time.Time, staleAfter time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := subject + "\x00" + key
	n, ok := m.notifications[k]
	if ok && (n.status == model.NotificationSent || (n.status == model.NotificationSending && now.Sub(n.updated) < staleAfter)) {
		return false, nil
	}
	m.notifications[k] = memNotif{status: model.NotificationSending, updated: now}
	return true, nil
}

// FinishNotification implements model.NotificationStore.
func (m *Memory) FinishNotification(_ context.Context, subject, key string, status model.NotificationStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := subject + "\x00" + key
	m.notifications[k] = memNotif{status: status, updated: time.Now()}
	return nil
}

// ClaimOutbox implements model.OutboxQueue.
func (m *Memory) ClaimOutbox(_ context.Context, limit int, lease time.Duration, now time.Time) ([]model.OutboxRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.OutboxRecord
	for i := range m.outbox {
		o := &m.outbox[i]
		if o.published || o.lockedUntil.After(now) {
			continue
		}
		o.lockedUntil = now.Add(lease)
		out = append(out, o.rec)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

// MarkPublished implements model.OutboxQueue.
func (m *Memory) MarkPublished(_ context.Context, ids []int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	set := map[int64]bool{}
	for _, id := range ids {
		set[id] = true
	}
	for i := range m.outbox {
		if set[m.outbox[i].rec.ID] {
			m.outbox[i].published = true
		}
	}
	return nil
}

// Purge implements model.Store.
func (m *Memory) Purge(_ context.Context, before time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, at := range m.inbound {
		if at.Before(before) {
			delete(m.inbound, id)
		}
	}
	kept := m.outbox[:0]
	for _, o := range m.outbox {
		if !o.published || !o.createdAt.Before(before) {
			kept = append(kept, o)
		}
	}
	m.outbox = kept
	for id, a := range m.approvals {
		if a.Status != model.ApprovalPending && a.DecidedAt != nil && a.DecidedAt.Before(before) {
			delete(m.approvals, id)
			delete(m.byIdem, a.Subject+"\x00"+a.IdempotencyKey)
		}
	}
	return nil
}

// Ping implements model.Store.
func (m *Memory) Ping(context.Context) error { return nil }

// Outbox returns every enqueued record (published or not). Test helper.
func (m *Memory) Outbox() []model.OutboxRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.OutboxRecord, 0, len(m.outbox))
	for _, o := range m.outbox {
		out = append(out, o.rec)
	}
	return out
}
