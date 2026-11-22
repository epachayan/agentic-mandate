package store

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

// Memory is an in-process Store for tests and local runs.
type Memory struct {
	mu       sync.Mutex
	certs    map[string]Certificate
	idem     map[[2]string]IdempotencyRecord
	revoked  map[string]bool
	number   int64
	blocks   []block
	revs     []Revocation
	log      []audit.Entry
	nodes    map[audit.Coord][]byte
	outbox   []memOutbox
	outboxID int64
	slots    map[[2]string]int
}

type block struct {
	by, value string
	until     time.Time
}

type memOutbox struct {
	rec       Outbox
	lockedTo  time.Time
	published bool
}

// NewMemory returns an empty store.
func NewMemory() *Memory {
	return &Memory{certs: map[string]Certificate{}, idem: map[[2]string]IdempotencyRecord{}, revoked: map[string]bool{},
		nodes: map[audit.Coord][]byte{}}
}

// Idempotency implements IdempotencyStore.
func (m *Memory) Idempotency(_ context.Context, workload, key string) (*IdempotencyRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.idem[[2]string{workload, key}]; ok {
		return &r, nil
	}
	return nil, nil
}

func (m *Memory) putIdem(idem IdempotencyRecord) error {
	k := [2]string{idem.Workload, idem.Key}
	if old, ok := m.idem[k]; ok {
		if old.Fingerprint != idem.Fingerprint {
			return ErrIdempotencyConflict
		}
		return &ReplayError{Record: old} // the same request committed first (CXR-02)
	}
	m.idem[k] = idem
	return nil
}

// chainAudit links e to the head of the log and computes the Merkle nodes it completes, without
// changing the store, so a caller can fail before any write. commitAudit then stores both.
func (m *Memory) chainAudit(e audit.Entry) (audit.Entry, map[audit.Coord][]byte, error) {
	prev := audit.Genesis
	if n := len(m.log); n > 0 {
		prev = m.log[n-1].Hash
	}
	audit.Chain(int64(len(m.log)), prev, &e)
	nodes, err := audit.AppendNodes(e.Seq-1, audit.LeafHash(e.Hash), func(c audit.Coord) ([]byte, error) {
		if h, ok := m.nodes[c]; ok {
			return h, nil
		}
		return nil, fmt.Errorf("merkle node %d/%d missing", c.Level, c.Index)
	})
	return e, nodes, err
}

func (m *Memory) commitAudit(e audit.Entry, nodes map[audit.Coord][]byte) {
	m.log = append(m.log, e)
	for c, h := range nodes {
		m.nodes[c] = h
	}
}

// AuditNodes reads stored Merkle nodes; absent coordinates are absent from the result.
func (m *Memory) AuditNodes(_ context.Context, coords []audit.Coord) (map[audit.Coord][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[audit.Coord][]byte, len(coords))
	for _, c := range coords {
		if h, ok := m.nodes[c]; ok {
			out[c] = h
		}
	}
	return out, nil
}

// Issue implements CertificateStore.
func (m *Memory) Issue(_ context.Context, c Certificate, idem IdempotencyRecord, e audit.Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blockedLocked(c.Subject, c.Workload, c.IssuedAt) {
		return ErrBlocked
	}
	if c.ParentSerial != "" && m.revoked[c.ParentSerial] {
		return ErrParentRevoked
	}
	entry, nodes, err := m.chainAudit(e)
	if err != nil {
		return err
	}
	if err := m.putIdem(idem); err != nil {
		return err
	}
	m.certs[c.Serial] = c
	m.commitAudit(entry, nodes)
	return nil
}

// Deny implements AuditLog.
func (m *Memory) Deny(_ context.Context, e audit.Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, nodes, err := m.chainAudit(e)
	if err != nil {
		return err
	}
	m.commitAudit(entry, nodes)
	return nil
}

// Certificate implements CertificateStore.
func (m *Memory) Certificate(_ context.Context, serial string) (*Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.certs[serial]; ok {
		return &c, nil
	}
	return nil, ErrNotFound
}

// Certs implements CertificateStore.
func (m *Memory) Certs(_ context.Context, by, value string, now time.Time) ([]Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Certificate
	for _, c := range m.certs {
		if !c.NotAfter.After(now) {
			continue
		}
		var v string
		switch by {
		case BySerial:
			v = c.Serial
		case ByRunID:
			v = c.RunID
		case BySub:
			v = c.Subject
		case ByWorkload:
			v = c.Workload
		case ByParent:
			v = c.ParentSerial
		}
		if v == value {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Serial < out[j].Serial })
	return out, nil
}

// CountPayments implements CertificateStore.
func (m *Memory) CountPayments(_ context.Context, runID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, c := range m.certs {
		if c.RunID == runID && c.Kind == "payment" {
			n++
		}
	}
	return n, nil
}

// NextPayment implements CertificateStore.
func (m *Memory) NextPayment(_ context.Context, workload, runID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.slots == nil {
		m.slots = map[[2]string]int{}
	}
	k := [2]string{workload, runID}
	if _, ok := m.slots[k]; !ok {
		for _, c := range m.certs { // runs that had payments before the allocator existed
			if c.Workload == workload && c.RunID == runID && c.Kind == "payment" {
				m.slots[k]++
			}
		}
	}
	m.slots[k]++
	return m.slots[k], nil
}

// Revoke implements RevocationStore.
func (m *Memory) Revoke(_ context.Context, r Revocation, serials []string, idem IdempotencyRecord, e audit.Entry,
	evt func(int64, []string) (Outbox, error)) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.idem[[2]string{idem.Workload, idem.Key}]; ok {
		if old.Fingerprint != idem.Fingerprint {
			return 0, ErrIdempotencyConflict
		}
		return m.number, &ReplayError{Record: old}
	}
	all := m.resolveLocked(r, serials)
	var added []string
	for _, s := range all {
		if !m.revoked[s] {
			added = append(added, s)
		}
	}
	if r.Respond != nil {
		body, err := r.Respond(all)
		if err != nil {
			return 0, err
		}
		idem.Body = body
	}
	number := m.number
	var rec *Outbox
	if len(added) > 0 {
		number++
		o, err := evt(number, added)
		if err != nil {
			return 0, err
		}
		rec = &o
	}
	entry, nodes, err := m.chainAudit(e)
	if err != nil {
		return 0, err
	}
	for _, s := range added {
		m.revoked[s] = true
	}
	m.number = number
	if r.BlockUntil != nil {
		m.blocks = append(m.blocks, block{r.By, r.Value, *r.BlockUntil})
	}
	m.revs = append(m.revs, r)
	m.idem[[2]string{idem.Workload, idem.Key}] = idem
	m.commitAudit(entry, nodes)
	if rec != nil {
		m.outboxID++
		rec.ID = m.outboxID
		m.outbox = append(m.outbox, memOutbox{rec: *rec})
	}
	return number, nil
}

// Revoked implements RevocationStore.
func (m *Memory) Revoked(_ context.Context, now time.Time, leeway time.Duration) ([]string, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for s := range m.revoked {
		c, ok := m.certs[s]
		if !ok || c.NotAfter.Add(leeway).After(now) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, m.number, nil
}

// IsRevoked implements RevocationStore.
func (m *Memory) IsRevoked(_ context.Context, serial string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revoked[serial], nil
}

// Blocked implements RevocationStore.
func (m *Memory) Blocked(_ context.Context, sub, workload string, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.blockedLocked(sub, workload, now), nil
}

func (m *Memory) blockedLocked(sub, workload string, now time.Time) bool {
	return slices.ContainsFunc(m.blocks, func(b block) bool {
		return b.until.After(now) && ((b.by == BySub && b.value == sub) || (b.by == ByWorkload && b.value == workload))
	})
}

// resolveLocked returns serials plus, when r.Since is set, every certificate matching r.By/r.Value
// (and the children of matching run certificates) as of now, under the store lock (CXR-01).
func (m *Memory) resolveLocked(r Revocation, serials []string) []string {
	set := map[string]bool{}
	for _, s := range serials {
		set[s] = true
	}
	if !r.Since.IsZero() {
		var runs []string
		for _, c := range m.certs {
			if c.NotAfter.After(r.Since) && (r.Workload == "" || c.Workload == r.Workload) && selected(c, r.By, r.Value) {
				set[c.Serial] = true
				if c.Kind == "run" {
					runs = append(runs, c.Serial)
				}
			}
		}
		for _, c := range m.certs {
			if c.NotAfter.After(r.Since) && slices.Contains(runs, c.ParentSerial) {
				set[c.Serial] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func selected(c Certificate, by, value string) bool {
	switch by {
	case BySerial:
		return c.Serial == value
	case ByRunID:
		return c.RunID == value
	case BySub:
		return c.Subject == value
	case ByWorkload:
		return c.Workload == value
	case ByParent:
		return c.ParentSerial == value
	}
	return false
}

// Audit implements AuditLog.
func (m *Memory) Audit(context.Context) ([]audit.Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.log), nil
}

// AuditHead implements AuditLog.
func (m *Memory) AuditHead(context.Context) (int64, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.log) == 0 {
		return 0, audit.Genesis, nil
	}
	return int64(len(m.log)), m.log[len(m.log)-1].Hash, nil
}

// AuditFirstIssue implements AuditLog.
func (m *Memory) AuditFirstIssue(_ context.Context, serials []string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.log {
		if e.Action == audit.ActionIssue && e.Outcome == audit.OutcomeOK && slices.Contains(serials, e.Serial) {
			return e.Seq, nil
		}
	}
	return 0, nil
}

// AuditFrom implements AuditLog.
func (m *Memory) AuditFrom(_ context.Context, from int64, limit int) ([]audit.Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if from < 1 {
		from = 1
	}
	if from > int64(len(m.log)) {
		return nil, nil
	}
	end := min(int64(len(m.log)), from-1+int64(limit)+1)
	return slices.Clone(m.log[from-1 : end]), nil
}

// TamperAudit rewrites one stored entry's subject without fixing the chain (tests only).
func (m *Memory) TamperAudit(seq int64, sub string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.log[seq-1].Sub = sub
}

// ClaimOutbox implements OutboxQueue.
func (m *Memory) ClaimOutbox(_ context.Context, limit int, lease time.Duration, now time.Time) ([]Outbox, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Outbox
	for i := range m.outbox {
		o := &m.outbox[i]
		if o.published || o.lockedTo.After(now) {
			continue
		}
		o.lockedTo = now.Add(lease)
		out = append(out, o.rec)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

// MarkPublished implements OutboxQueue.
func (m *Memory) MarkPublished(_ context.Context, ids []int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.outbox {
		if slices.Contains(ids, m.outbox[i].rec.ID) {
			m.outbox[i].published = true
		}
	}
	return nil
}

// Ping implements Store.
func (m *Memory) Ping(context.Context) error { return nil }
