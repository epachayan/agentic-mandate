// Package revoke records revocations and serves the signed revocation list
// (contracts/delegation.md sections 7, 8 and 10).
package revoke

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/epachayan/agentic-mandate/libs/go/revocationlist"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/events"
	"github.com/epachayan/agentic-mandate/trust/internal/keys"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

// Leeway after not_after during which a revoked serial stays on the list.
const Leeway = 30 * time.Second

// Request is a revocation request (already strictly decoded).
type Request struct {
	By         string     `json:"by"`
	Value      string     `json:"value"`
	Reason     string     `json:"reason"`
	BlockUntil *time.Time `json:"block_until,omitempty"`
}

// Caller is who asks. Any is true only for revoke_any from an operator SPIFFE ID.
type Caller struct {
	Workload string
	ClientID string
	Sub      string
	Any      bool
}

// Result of a revocation; also the stored idempotent response.
type Result struct {
	RevocationID string   `json:"revocation_id"`
	Serials      []string `json:"serials"`
}

// Store is the persistence revocation needs: the certificates a selector names, and the
// revocations themselves.
type Store interface {
	store.CertificateStore
	store.RevocationStore
}

// Service revokes and signs lists.
type Service struct {
	Store  Store
	Key    *keys.JWSKey
	Issuer string
	Now    func() time.Time
	ReSign time.Duration // re-sign interval without changes; default 5 s

	mu     sync.Mutex
	cached signedList
}

type signedList struct {
	jws, etag string
	number    int64
	at        time.Time
}

// ErrNotFound is returned when a serial to revoke does not exist.
var ErrNotFound = errors.New("certificate not found")

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// DefaultBlock is how long revoking by sub or workload blocks new issuance when the request does
// not say (OVERRIDES 9a: a kill switch must stop future certificates too). Revoke again to extend.
const DefaultBlock = 24 * time.Hour

// ApplyDefaults gives a sub or workload revocation its block when none was asked for.
func (s *Service) ApplyDefaults(r *Request) {
	if (r.By == store.BySub || r.By == store.ByWorkload) && r.BlockUntil == nil {
		until := s.now().Add(DefaultBlock)
		r.BlockUntil = &until
	}
}

// Validate checks the shape and the caller's authority (ADR D17) without touching state.
func (s *Service) Validate(c Caller, r Request) *policy.Refusal {
	switch r.By {
	case store.BySerial, store.ByRunID, store.BySub, store.ByWorkload:
	default:
		return policy.RefuseInvalid("by must be serial, run_id, sub or workload")
	}
	if r.Value == "" || len(r.Value) > 2048 || len(r.Reason) > 200 {
		return policy.RefuseInvalid("value is required (<= 2048) and reason is at most 200 characters")
	}
	if r.BlockUntil != nil {
		if r.By != store.BySub && r.By != store.ByWorkload {
			return policy.RefuseInvalid("block_until is allowed only with by=sub or by=workload")
		}
		now := s.now()
		if !r.BlockUntil.After(now) || r.BlockUntil.After(now.Add(DefaultBlock+time.Minute)) {
			return policy.RefuseInvalid("block_until must be in the next 24 hours")
		}
	}
	if !c.Any && r.By != store.BySerial && r.By != store.ByRunID {
		return policy.RefuseRevocation("revoking by sub or workload needs delegations:revoke_any from an operator")
	}
	return nil
}

// Targets resolves the request to serials, including payment children of revoked run
// certificates, and enforces that a plain revoke touches only the caller's own workload.
func (s *Service) Targets(ctx context.Context, c Caller, r Request) ([]string, *policy.Refusal, error) {
	now := s.now()
	var certs []store.Certificate
	if r.By == store.BySerial {
		cert, err := s.Store.Certificate(ctx, r.Value)
		switch {
		case errors.Is(err, store.ErrNotFound):
			if !c.Any {
				return nil, policy.RefuseRevocation("unknown serial"), nil
			}
			return []string{r.Value}, nil, nil // an operator may pre-emptively list a serial
		case err != nil:
			return nil, nil, err
		}
		certs = []store.Certificate{*cert}
	} else {
		var err error
		if certs, err = s.Store.Certs(ctx, r.By, r.Value, now.Add(-Leeway)); err != nil {
			return nil, nil, err
		}
	}
	set := map[string]bool{}
	for _, cert := range certs {
		if !c.Any && cert.Workload != c.Workload {
			return nil, policy.RefuseRevocation("certificate " + cert.Serial + " was issued to another workload"), nil
		}
		set[cert.Serial] = true
		if cert.Kind == "run" {
			kids, err := s.Store.Certs(ctx, store.ByParent, cert.Serial, now.Add(-Leeway))
			if err != nil {
				return nil, nil, err
			}
			for _, k := range kids {
				set[k.Serial] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil, nil
}

// Commit records the revocation with its idempotency record (the response body) and audit entry,
// and enqueues the event when anything was newly revoked.
func (s *Service) Commit(ctx context.Context, c Caller, r Request, serials []string, workload, key, fingerprint string) (Result, []byte, error) {
	now := s.now()
	rev := store.Revocation{ID: events.NewID("rev_"), By: r.By, Value: r.Value, Reason: r.Reason, At: now, BlockUntil: r.BlockUntil}
	// The store resolves the selector again under its revocation lock, so a certificate committed
	// after Targets ran is revoked too (CXR-01); a plain revoke stays limited to the caller's workload.
	rev.Since = now.Add(-Leeway)
	if !c.Any {
		rev.Workload = c.Workload
	}
	var res Result
	var body []byte
	rev.Respond = func(all []string) ([]byte, error) {
		res = Result{RevocationID: rev.ID, Serials: slices.Clone(all)}
		if res.Serials == nil {
			res.Serials = []string{}
		}
		var err error
		body, err = json.Marshal(res)
		return body, err
	}
	entry := audit.Entry{At: now, Action: audit.ActionRevoke, Outcome: audit.OutcomeOK, Workload: c.Workload, ClientID: c.ClientID,
		Sub: c.Sub, Detail: map[string]string{"by": r.By, "value": r.Value, "reason": r.Reason, "count": strconv.Itoa(len(serials))}}
	switch r.By {
	case store.ByRunID:
		entry.RunID = r.Value
	case store.BySerial:
		entry.Serial = r.Value
	}
	evt := func(n int64, added []string) (store.Outbox, error) {
		data := events.Revoked{RevocationID: rev.ID, By: r.By, Value: r.Value, Serials: added, ListNumber: n,
			RevokedAt: now.UTC().Format(time.RFC3339Nano)}
		if r.BlockUntil != nil {
			data.BlockUntil = r.BlockUntil.UTC().Format(time.RFC3339)
		}
		return events.Build(ctx, revocationlist.Subject, revocationlist.EventType, r.Value, "", now, data)
	}
	idem := store.IdempotencyRecord{Workload: workload, Key: key, Fingerprint: fingerprint, Status: 200, Body: body}
	if _, err := s.Store.Revoke(ctx, rev, serials, idem, entry, evt); err != nil {
		return Result{}, nil, err
	}
	s.mu.Lock()
	s.cached = signedList{} // force a fresh list
	s.mu.Unlock()
	return res, body, nil
}

// List returns the current signed list and its ETag, re-signing on change or every ReSign.
func (s *Service) List(ctx context.Context) (jws, etag string, err error) {
	now := s.now()
	serials, number, err := s.Store.Revoked(ctx, now, Leeway)
	if err != nil {
		return "", "", err
	}
	every := s.ReSign
	if every == 0 {
		every = 5 * time.Second
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached.jws != "" && s.cached.number == number && now.Sub(s.cached.at) < every {
		return s.cached.jws, s.cached.etag, nil
	}
	if serials == nil {
		serials = []string{}
	}
	payload, _ := json.Marshal(map[string]any{"iss": s.Issuer, "number": number, "issued_at": now.Unix(), "serials": serials})
	jws, err = s.Key.Sign(revocationlist.TokenType, payload)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(jws))
	s.cached = signedList{jws: jws, etag: `"` + hex.EncodeToString(sum[:16]) + `"`, number: number, at: now}
	return s.cached.jws, s.cached.etag, nil
}
