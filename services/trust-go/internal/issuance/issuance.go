// Package issuance decides and records agent certificates (contracts/delegation.md section 7): a
// run certificate, a payment certificate under a run certificate, and the renewal of a run
// certificate.
//
// The service owns the issuance rules: the kill switch and rate limits, request shape per kind,
// parent verification, the per-run payment cap, policy (allow-lists, caps, narrowing), signing and
// the atomic store write. Transport concerns (who the mTLS peer is, the access token, the
// Idempotency-Key header, JSON) stay in the HTTP layer, which passes them in as a Caller and an
// Idempotency value.
package issuance

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/delegation"
	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/ca"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/ratelimit"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

// MaxPaymentsPerRun caps the /pay/<n> suffix of a run's payment certificates (CXR-17).
const MaxPaymentsPerRun = 999

// Store is the persistence the service needs.
type Store interface {
	Blocked(ctx context.Context, subject, workload string, now time.Time) (bool, error)
	NextPayment(ctx context.Context, workload, runID string) (int, error)
	Certificate(ctx context.Context, serial string) (*store.Certificate, error)
	IsRevoked(ctx context.Context, serial string) (bool, error)
	Issue(ctx context.Context, c store.Certificate, record store.IdempotencyRecord, e audit.Entry) error
}

// Service issues and renews agent certificates.
type Service struct {
	Store         Store
	Authority     *ca.Authority
	Policy        policy.Config
	Roots         []*x509.Certificate
	Intermediates []*x509.Certificate
	Limits        *ratelimit.Limiter
	Now           func() time.Time
}

// Caller is who asks: the mTLS peer (the workload and the key of its SVID) and the access token's
// principal (the user and the client).
type Caller struct {
	Workload  string
	PublicKey crypto.PublicKey
	Principal auth.Principal
}

// Idempotency identifies a request for replay: the Idempotency-Key and the request fingerprint.
type Idempotency struct {
	Key         string
	Fingerprint string
}

// Request asks for a new certificate. Kind decides which fields apply: a run certificate takes a
// RunID and no parent or payee; a payment certificate takes a Parent (base64url DER of the run
// certificate) and a PayeeID, and its run comes from the parent.
type Request struct {
	Kind           string
	RunID          string
	Parent         string
	Scopes         []string
	TTL            time.Duration
	Currency       string
	MaxAmountMinor int64
	PayeeID        string
}

// Plan is a decided certificate, ready to be signed and stored by Issue.
type Plan struct {
	Action    string // audit.ActionIssue or audit.ActionRenew
	Decision  policy.Decision
	SAN       string
	ParentDER []byte // nil for run certificates
}

// Issued is the result of a successful issuance, in its JSON form (contracts/delegation.md
// section 7). Body is that JSON, also stored for idempotent replay.
type Issued struct {
	Serial      string `json:"serial"`
	Kind        string `json:"kind"`
	NotAfter    string `json:"not_after"`
	Certificate string `json:"certificate"`
	Header      string `json:"header"`
	Body        []byte `json:"-"`
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Admit applies the kill switch and the per-workload and per-user rate limits.
func (s *Service) Admit(ctx context.Context, c Caller) *policy.Refusal {
	blocked, err := s.Store.Blocked(ctx, c.Principal.Subject, c.Workload, s.now())
	if err != nil {
		return policy.RefuseInvalid("block check unavailable") // fail closed
	}
	if blocked {
		return policy.RefuseBlocked("the user or workload")
	}
	if !s.Limits.Allow("w:"+c.Workload) || !s.Limits.Allow("s:"+c.Principal.Subject) {
		return policy.RefuseRateLimited()
	}
	return nil
}

// PlanIssue decides a new run or payment certificate. A non-nil error is a store failure; a
// refusal is a decision.
func (s *Service) PlanIssue(ctx context.Context, c Caller, req Request) (Plan, *policy.Refusal, error) {
	now := s.now()
	switch req.Kind {
	case delegation.KindRun:
		return s.planRun(c, req, now)
	case delegation.KindPayment:
		return s.planPayment(ctx, c, req, now)
	default:
		return Plan{}, policy.RefuseInvalid(`kind must be "run" or "payment"`), nil
	}
}

func (s *Service) planRun(c Caller, req Request, now time.Time) (Plan, *policy.Refusal, error) {
	if req.Parent != "" || req.PayeeID != "" {
		return Plan{}, policy.RefuseInvalid("a run certificate has no parent and no payee"), nil
	}
	dec, ref := s.Policy.Run(c.Workload, c.Principal.Subject, policy.RunRequest{RunID: req.RunID, Scopes: req.Scopes, TTL: req.TTL,
		Currency: req.Currency, MaxAmountMinor: req.MaxAmountMinor}, now)
	if ref != nil {
		return Plan{}, ref, nil
	}
	return Plan{Action: audit.ActionIssue, Decision: dec, SAN: runSAN(c.Workload, req.RunID)}, nil, nil
}

func (s *Service) planPayment(ctx context.Context, c Caller, req Request, now time.Time) (Plan, *policy.Refusal, error) {
	if req.RunID != "" {
		return Plan{}, policy.RefuseInvalid("the run of a payment certificate comes from its parent"), nil
	}
	parentDER, parent, ref := s.verifyParent(ctx, c, req.Parent, now)
	if ref != nil {
		return Plan{}, ref, nil
	}
	n, err := s.Store.NextPayment(ctx, c.Workload, parent.Leaf.RunID) // atomic (CXR-17)
	if err != nil {
		return Plan{}, nil, err
	}
	if n > MaxPaymentsPerRun {
		return Plan{}, policy.RefuseInvalid("too many payment certificates for this run"), nil
	}
	dec, ref := s.Policy.Payment(c.Workload, c.Principal.Subject, parent.Leaf, parent.Leaf.JTI, parent.LeafNotAfter, policy.PaymentRequest{
		Scopes: req.Scopes, PayeeID: req.PayeeID, Currency: req.Currency, MaxAmountMinor: req.MaxAmountMinor, TTL: req.TTL}, now)
	if ref != nil {
		return Plan{}, ref, nil
	}
	san := runSAN(c.Workload, parent.Leaf.RunID) + "/pay/" + strconv.Itoa(n)
	return Plan{Action: audit.ActionIssue, Decision: dec, SAN: san, ParentDER: parentDER}, nil, nil
}

// verifyParent checks a supplied parent with the same verifier consumers use (R1 to R10), against
// this authority's own revocation state, with the caller as peer and the token subject as sub.
func (s *Service) verifyParent(ctx context.Context, c Caller, parentB64 string, now time.Time) ([]byte, *delegation.Result, *policy.Refusal) {
	der, err := base64.RawURLEncoding.DecodeString(parentB64)
	if err != nil || len(der) == 0 {
		return nil, nil, policy.RefuseParent("parent is not base64url DER")
	}
	res := s.verify(der, c, now)
	if !res.OK {
		return nil, nil, policy.RefuseParent("parent fails verification: " + res.Reason)
	}
	if res.Leaf.Kind != delegation.KindRun {
		return nil, nil, policy.RefuseParent("parent is not a run certificate")
	}
	known, err := s.Store.Certificate(ctx, res.Leaf.JTI)
	if err != nil || known.Workload != c.Workload {
		return nil, nil, policy.RefuseParent("parent was not issued by this authority to this workload")
	}
	for _, serial := range res.Serials { // the parent and the intermediate (CXR-27)
		revoked, err := s.Store.IsRevoked(ctx, serial)
		if err != nil || revoked {
			return nil, nil, policy.RefuseParent("parent or its intermediate is revoked")
		}
	}
	return der, &res, nil
}

// PlanRenewal decides a new run certificate replacing serial. RunID is the run the refusal belongs
// to, for the audit entry, once the stored certificate is known.
func (s *Service) PlanRenewal(ctx context.Context, c Caller, serial string, ttl time.Duration) (plan Plan, runID string, ref *policy.Refusal) {
	now := s.now()
	cert, err := s.Store.Certificate(ctx, serial)
	if err != nil {
		return Plan{}, "", policy.RefuseRenewal("unknown serial")
	}
	if ref := s.renewable(ctx, cert, c, now); ref != nil {
		return Plan{}, cert.RunID, ref
	}
	old := s.verify(cert.DER, c, now)
	if !old.OK {
		return Plan{}, cert.RunID, policy.RefuseRenewal("stored certificate no longer verifies: " + old.Reason)
	}
	// Re-apply today's policy: an allow-list or cap tightened since issuance applies to the renewal.
	claims := old.Leaf
	dec, ref := s.Policy.Run(c.Workload, c.Principal.Subject, policy.RunRequest{RunID: claims.RunID, Scopes: claims.Scopes,
		TTL: ttl, Currency: claims.Currency, MaxAmountMinor: claims.MaxAmountMinor}, now)
	if ref != nil {
		return Plan{}, claims.RunID, ref
	}
	return Plan{Action: audit.ActionRenew, Decision: dec, SAN: runSAN(c.Workload, claims.RunID)}, claims.RunID, nil
}

// renewable checks a stored certificate may be renewed by this caller now.
func (s *Service) renewable(ctx context.Context, cert *store.Certificate, c Caller, now time.Time) *policy.Refusal {
	revoked, err := s.Store.IsRevoked(ctx, cert.Serial)
	switch {
	case err != nil || revoked:
		return policy.RefuseRenewal("the certificate is revoked")
	case cert.Kind != delegation.KindRun:
		return policy.RefuseRenewal("only run certificates are renewed; ask for a new payment certificate")
	case cert.Workload != c.Workload || cert.Subject != c.Principal.Subject:
		return policy.RefuseRenewal("the certificate belongs to another workload or user")
	case !cert.NotAfter.After(now):
		return policy.RefuseRenewal("the certificate has expired")
	}
	return nil
}

// verify runs the consumer verifier over der chained to this authority's intermediate.
func (s *Service) verify(der []byte, c Caller, now time.Time) delegation.Result {
	return delegation.Verify(delegation.Input{
		Header: delegation.EncodeHeader(der, s.Authority.Intermediate.Raw), Roots: s.Roots, Intermediate: s.Intermediates, Now: now,
		Revocation: delegation.Revocation{IssuedAt: now}, PeerID: c.Workload, TokenSub: c.Principal.Subject, ParentCheck: true,
	})
}

// Issue signs the plan's certificate and stores it with its idempotency record and audit entry in
// one transaction. A refusal is a decision taken at commit time (the kill switch or a parent
// revoked meanwhile, CXR-01). A *store.ReplayError or store.ErrIdempotencyConflict means another
// request with this key committed first.
func (s *Service) Issue(ctx context.Context, c Caller, plan Plan, idem Idempotency) (Issued, *policy.Refusal, error) {
	now := s.now()
	claims := plan.Decision.Claims
	signed, err := s.Authority.Issue(ca.Spec{Claims: claims, SAN: plan.SAN, PublicKey: c.PublicKey,
		NotBefore: now.Add(-30 * time.Second), NotAfter: plan.Decision.NotAfter})
	if errors.Is(err, ca.ErrBadSpec) {
		return Issued{}, policy.RefuseInvalid(err.Error()), nil
	}
	if err != nil {
		return Issued{}, nil, err
	}
	chain := [][]byte{signed.DER}
	if plan.ParentDER != nil {
		chain = append(chain, plan.ParentDER)
	}
	chain = append(chain, s.Authority.Intermediate.Raw)
	out := Issued{Serial: signed.Serial, Kind: claims.Kind, NotAfter: plan.Decision.NotAfter.UTC().Format(time.RFC3339),
		Certificate: base64.RawURLEncoding.EncodeToString(signed.DER), Header: delegation.EncodeHeader(chain...)}
	out.Body, _ = json.Marshal(out)
	cert := store.Certificate{Serial: signed.Serial, Kind: claims.Kind, Subject: claims.Sub, Workload: claims.Workload, RunID: claims.RunID,
		ParentSerial: claims.ParentSerial, IssuedAt: now, NotAfter: plan.Decision.NotAfter, DER: signed.DER}
	record := store.IdempotencyRecord{Workload: c.Workload, Key: idem.Key, Fingerprint: idem.Fingerprint, Status: http.StatusCreated, Body: out.Body}
	entry := audit.Entry{At: now, Action: plan.Action, Outcome: audit.OutcomeOK, Workload: c.Workload, ClientID: c.Principal.ClientID,
		Sub: c.Principal.Subject, RunID: claims.RunID, Serial: signed.Serial, Detail: map[string]string{
			"kind": claims.Kind, "scopes": strings.Join(claims.Scopes, " "), "parent": claims.ParentSerial,
			"payee_id": claims.PayeeID, "max_amount_minor": strconv.FormatInt(claims.MaxAmountMinor, 10), "not_after": out.NotAfter}}
	switch err := s.Store.Issue(ctx, cert, record, entry); {
	case errors.Is(err, store.ErrBlocked): // a kill switch committed after Admit (CXR-01)
		return Issued{}, policy.RefuseBlocked("the user or workload"), nil
	case errors.Is(err, store.ErrParentRevoked):
		return Issued{}, policy.RefuseParent("parent is revoked"), nil
	case err != nil:
		return Issued{}, nil, err
	}
	return out, nil, nil
}

func runSAN(workload, runID string) string { return workload + "/run/" + runID }
