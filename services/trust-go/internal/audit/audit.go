// Package audit defines the append-only decision log and its hash chain
// (contracts/delegation.md section 9). The store appends; this package hashes and verifies.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"
)

// Actions and outcomes.
const (
	ActionIssue  = "issue"
	ActionRenew  = "renew"
	ActionRevoke = "revoke"
	OutcomeOK    = "ok"
	OutcomeDeny  = "deny"
)

// IsIssuance reports whether an entry with this action issued a certificate: an issue, or a
// renewal, which issues a new certificate for the same run (contracts/evidence.md).
func IsIssuance(action string) bool { return action == ActionIssue || action == ActionRenew }

// Entry is one decision. Seq, PrevHash and Hash are assigned by the store when appending.
type Entry struct {
	Seq      int64
	At       time.Time
	Action   string
	Outcome  string
	Workload string
	ClientID string
	Sub      string
	RunID    string
	Serial   string
	Detail   map[string]string
	PrevHash []byte
	Hash     []byte
}

// Genesis is the prev_hash of the first entry.
var Genesis = make([]byte, sha256.Size)

// Normalize truncates the time to what Postgres stores (microseconds, UTC) so a hash computed
// before insert verifies after a round trip.
func (e *Entry) Normalize() { e.At = e.At.UTC().Truncate(time.Microsecond) }

// Canonical is the hashed form: the entry without its hash fields, keys sorted, no whitespace.
func (e Entry) Canonical() []byte {
	m := map[string]string{
		"seq": strconv.FormatInt(e.Seq, 10), "at": e.At.UTC().Format("2006-01-02T15:04:05.000000Z"),
		"action": e.Action, "outcome": e.Outcome, "workload": e.Workload, "client_id": e.ClientID,
		"sub": e.Sub, "run_id": e.RunID, "serial": e.Serial,
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteByte('{')
	for _, k := range keys {
		kj, _ := json.Marshal(k)
		vj, _ := json.Marshal(m[k])
		b.Write(kj)
		b.WriteByte(':')
		b.Write(vj)
		b.WriteByte(',')
	}
	b.WriteString(`"detail":`)
	b.Write(canonicalDetail(e.Detail))
	b.WriteByte('}')
	return b.Bytes()
}

func canonicalDetail(d map[string]string) []byte {
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kj, _ := json.Marshal(k)
		vj, _ := json.Marshal(d[k])
		b.Write(kj)
		b.WriteByte(':')
		b.Write(vj)
	}
	b.WriteByte('}')
	return b.Bytes()
}

// Hash computes entry_hash = SHA-256(prev_hash || canonical entry).
func Hash(prev []byte, e Entry) []byte {
	h := sha256.New()
	h.Write(prev)
	h.Write(e.Canonical())
	return h.Sum(nil)
}

// Chain fills Seq, PrevHash and Hash of e, appended after (prevSeq, prevHash).
func Chain(prevSeq int64, prevHash []byte, e *Entry) {
	e.Normalize()
	e.Seq = prevSeq + 1
	if prevHash == nil {
		prevHash = Genesis
	}
	e.PrevHash = prevHash
	e.Hash = Hash(prevHash, *e)
}

// ErrBroken is returned when the chain does not verify.
var ErrBroken = errors.New("audit chain broken")

// Verify checks a full log in order and returns its head hash.
func Verify(entries []Entry) ([]byte, error) {
	prev := Genesis
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			return nil, fmt.Errorf("%w at %d: sequence %d", ErrBroken, i+1, e.Seq)
		}
		if !bytes.Equal(e.PrevHash, prev) {
			return nil, fmt.Errorf("%w at %d: prev_hash", ErrBroken, e.Seq)
		}
		if !bytes.Equal(Hash(prev, e), e.Hash) {
			return nil, fmt.Errorf("%w at %d: entry_hash", ErrBroken, e.Seq)
		}
		prev = e.Hash
	}
	return prev, nil
}

// B64 encodes a hash for JSON.
func B64(h []byte) string { return base64.RawURLEncoding.EncodeToString(h) }
