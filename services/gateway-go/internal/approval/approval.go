// Package approval turns a payment intent into a human decision on WhatsApp and, when approved,
// into a signed approval assertion the bank agent can verify without trusting the orchestrator.
package approval

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"go.opentelemetry.io/otel/metric"

	"github.com/epachayan/agentic-mandate/gateway/internal/canon"
	"github.com/epachayan/agentic-mandate/gateway/internal/events"
	"github.com/epachayan/agentic-mandate/gateway/internal/keys"
	"github.com/epachayan/agentic-mandate/gateway/internal/model"
	"github.com/epachayan/agentic-mandate/gateway/internal/whatsapp"
	"github.com/epachayan/agentic-mandate/libs/go/auth"
)

// AssertionType is the JWS typ of a signed approval decision; buttonPrefix marks approval buttons.
const (
	AssertionType = "mandate-approval+jwt"
	buttonPrefix  = "apv:"
)

// Prompter is the WhatsApp side the service needs.
type Prompter interface {
	Prompt(ctx context.Context, to, body string, buttons []whatsapp.Button, templateParams []string) (string, error)
	Notify(ctx context.Context, to, text string) (string, error)
}

// Service owns the approval lifecycle.
type Service struct {
	Store        model.ApprovalStore
	WhatsApp     Prompter
	Key          keys.SigningKey
	Issuer       string // https://gateway.mandate.internal
	Audience     string // bank-agent
	AssertionTTL time.Duration
	DefaultTTL   time.Duration
	MaxTTL       time.Duration
	Now          func() time.Time
	Decisions    metric.Int64Counter // attributes: decision
	ForeignReply metric.Int64Counter
}

// Errors surfaced to the HTTP layer.
var (
	ErrPhoneNotVerified = errors.New("the user's phone number is not verified")
	ErrSubjectMismatch  = errors.New("intent.subject does not match the token subject")
	ErrBadTTL           = errors.New("ttl_seconds out of range")
	ErrIdempotencyReuse = errors.New("idempotency key reused with a different request")
)

// CreateRequest is the body of POST /v1/approvals.
type CreateRequest struct {
	CorrelationID string        `json:"correlation_id"`
	Intent        canon.Intent  `json:"intent"`
	Display       model.Display `json:"display"`
	TTLSeconds    int           `json:"ttl_seconds"`
}

// Create records a pending approval and prompts the user. It is idempotent on the key: a retry
// after a failed WhatsApp send re-sends the prompt; a retry after success returns the same row.
func (s *Service) Create(ctx context.Context, p auth.Principal, idemKey string, req CreateRequest) (model.Approval, error) {
	if !p.PhoneVerified || p.Phone == "" {
		return model.Approval{}, ErrPhoneNotVerified
	}
	if err := req.Intent.Validate(); err != nil {
		return model.Approval{}, err
	}
	if req.Intent.Subject != p.Subject {
		return model.Approval{}, ErrSubjectMismatch
	}
	ttl := s.DefaultTTL
	if req.TTLSeconds != 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl < time.Minute || ttl > s.MaxTTL {
		return model.Approval{}, ErrBadTTL
	}
	if req.CorrelationID == "" || len(req.CorrelationID) > 128 {
		return model.Approval{}, fmt.Errorf("correlation_id is required (max 128)")
	}
	now := s.Now().UTC()
	a := model.Approval{
		ID: events.NewID("apv_"), Subject: p.Subject, WaID: p.Phone, CorrelationID: req.CorrelationID,
		Intent: req.Intent, IntentHash: req.Intent.Hash(), Display: sanitizeDisplay(req.Display),
		Status: model.ApprovalPending, IdempotencyKey: idemKey, CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	stored, _, err := s.Store.CreateApproval(ctx, a)
	if errors.Is(err, model.ErrConflict) {
		return model.Approval{}, ErrIdempotencyReuse
	}
	if err != nil {
		return model.Approval{}, err
	}
	if stored.PromptSentAt == nil && stored.Status == model.ApprovalPending {
		if err := s.prompt(ctx, stored); err != nil {
			return stored, fmt.Errorf("prompt not delivered: %w", err)
		}
		_ = s.Store.MarkPromptSent(ctx, stored.ID, s.Now().UTC())
		t := s.Now().UTC()
		stored.PromptSentAt = &t
	}
	return stored, nil
}

func (s *Service) prompt(ctx context.Context, a model.Approval) error {
	amount := FormatAmount(a.Intent.Amount, a.Intent.Currency)
	mins := int(a.ExpiresAt.Sub(a.CreatedAt).Round(time.Minute) / time.Minute)
	body := fmt.Sprintf("Approve payment?\n\n%s to %s (%s)\nReference: %s\n\nThis request expires in %d minutes. Only approve if you asked for this payment.",
		amount, a.Display.PayeeName, a.Display.MaskedAccount, a.Intent.Reference, mins)
	buttons := []whatsapp.Button{
		{ID: buttonPrefix + a.ID + ":approve", Title: "Approve"},
		{ID: buttonPrefix + a.ID + ":reject", Title: "Reject"},
	}
	_, err := s.WhatsApp.Prompt(ctx, a.WaID, body, buttons,
		[]string{amount, a.Display.PayeeName + " (" + a.Display.MaskedAccount + ")", a.Intent.Reference, fmt.Sprintf("%d minutes", mins)})
	return err
}

// IsApprovalButton reports whether a button id belongs to this service.
func IsApprovalButton(id string) bool { return strings.HasPrefix(id, buttonPrefix) }

// HandleReply processes a verified webhook button reply. It never returns an error for things the
// user did (wrong number, stale button); those are logged and answered. Errors mean "retry the
// webhook" (storage unavailable).
func (s *Service) HandleReply(ctx context.Context, msgID, from, buttonID string) error {
	rest := strings.TrimPrefix(buttonID, buttonPrefix)
	id, verb, ok := strings.Cut(rest, ":")
	if !ok || (verb != "approve" && verb != "reject") {
		slog.WarnContext(ctx, "malformed approval button", "button_id", buttonID)
		return nil
	}
	a, err := s.Store.GetApproval(ctx, id)
	if errors.Is(err, model.ErrNotFound) {
		slog.WarnContext(ctx, "reply for unknown approval", "approval_id", id)
		return nil
	}
	if err != nil {
		return err
	}
	if from != a.WaID {
		// Someone other than the bound user pressed a forwarded button. Never decide on it.
		if s.ForeignReply != nil {
			s.ForeignReply.Add(ctx, 1)
		}
		slog.WarnContext(ctx, "approval reply from a different wa_id", "approval_id", id)
		return nil
	}
	now := s.Now().UTC()
	switch {
	case a.Status != model.ApprovalPending && a.DecisionMsgID == msgID:
		return nil // webhook redelivery of the reply that decided it
	case a.Status != model.ApprovalPending:
		s.tell(ctx, a.WaID, "That request was already "+string(a.Status)+".")
		return nil
	case !now.Before(a.ExpiresAt):
		return s.decide(ctx, a, model.ApprovalExpired, msgID, now, "That request has expired. Ask me again if you still want to pay.")
	case verb == "approve":
		return s.decide(ctx, a, model.ApprovalApproved, msgID, now, "Approved. I'm making the payment now and will confirm when the bank settles it.")
	default:
		return s.decide(ctx, a, model.ApprovalRejected, msgID, now, "Rejected. No payment will be made.")
	}
}

// ExpireDue expires pending approvals past their deadline. Safe to run on every replica.
func (s *Service) ExpireDue(ctx context.Context, limit int) (int, error) {
	due, err := s.Store.DueForExpiry(ctx, s.Now().UTC(), limit)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range due {
		if err := s.decide(ctx, a, model.ApprovalExpired, "", s.Now().UTC(), ""); err == nil {
			n++
		}
	}
	return n, nil
}

func (s *Service) decide(ctx context.Context, a model.Approval, to model.ApprovalStatus, msgID string, at time.Time, reply string) error {
	data := events.ApprovalDecided{
		ApprovalID: a.ID, CorrelationID: a.CorrelationID, Subject: a.Subject, IntentHash: a.IntentHash,
		Decision: string(to), DecidedAt: at.Format(time.RFC3339Nano),
	}
	if to == model.ApprovalApproved {
		assertion, err := s.Sign(a, at)
		if err != nil {
			return err
		}
		data.Assertion = assertion
	}
	evt, err := events.Build(ctx, events.SubjectApproval, events.TypeApprovalDecided, a.ID, a.CorrelationID, at, data)
	if err != nil {
		return err
	}
	err = s.Store.DecideApproval(ctx, a.ID, to, at, msgID, evt)
	switch {
	case errors.Is(err, model.ErrDuplicate):
		return nil // webhook redelivery; the first delivery already acted
	case errors.Is(err, model.ErrConflict):
		if msgID != "" {
			s.tell(ctx, a.WaID, "That request was already decided.")
		}
		return nil
	case err != nil:
		return err
	}
	if s.Decisions != nil {
		s.Decisions.Add(ctx, 1, metric.WithAttributes(attrDecision(string(to))))
	}
	if reply != "" {
		s.tell(ctx, a.WaID, reply)
	}
	return nil
}

func (s *Service) tell(ctx context.Context, to, text string) {
	if _, err := s.WhatsApp.Notify(ctx, to, text); err != nil {
		slog.WarnContext(ctx, "approval follow-up not delivered", "err", err)
	}
}

// Sign mints the approval assertion (contracts/tokens.md section 2).
func (s *Service) Sign(a model.Approval, at time.Time) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: s.Key.Private},
		(&jose.SignerOptions{}).WithType(AssertionType).WithHeader("kid", s.Key.ID))
	if err != nil {
		return "", err
	}
	claims := map[string]any{
		"iss": s.Issuer, "aud": s.Audience, "sub": a.Subject, "jti": a.ID,
		"iat": at.Unix(), "exp": at.Add(s.AssertionTTL).Unix(),
		"intent_hash": a.IntentHash, "decision": "approved", "amr": []string{"whatsapp_reply"},
		// What the prompt showed (already sanitised). The bank compares it with its registry
		// payee, so an approval of a prompt naming someone else cannot pay (ADR D30).
		"display": a.Display,
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

// sanitizeDisplay is the prompt text rule the bank recomputes from its registry (ADR D30): code
// points below U+0020 and U+007F become spaces, white space is trimmed, then the text is cut to 60
// (name) or 24 (account) code points. Vectors: contracts/testdata/approval-display-vectors.json.
func sanitizeDisplay(d model.Display) model.Display {
	clean := func(s string, n int) string {
		s = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, s)
		r := []rune(strings.TrimSpace(s))
		if len(r) > n {
			r = r[:n]
		}
		return string(r)
	}
	return model.Display{PayeeName: clean(d.PayeeName, 60), MaskedAccount: clean(d.MaskedAccount, 24)}
}

// FormatAmount renders "1450.00" INR as "₹1,450.00" with Indian digit grouping (12,34,567.00);
// other currencies get the code and western grouping.
func FormatAmount(amount, currency string) string {
	whole, frac, _ := strings.Cut(amount, ".")
	var grouped string
	if currency == "INR" {
		grouped = groupIndian(whole)
		return "₹" + grouped + "." + frac
	}
	grouped = groupThousands(whole)
	return currency + " " + grouped + "." + frac
}

func groupThousands(s string) string {
	var out []byte
	for i := range len(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, s[i])
	}
	return string(out)
}

func groupIndian(s string) string {
	if len(s) <= 3 {
		return s
	}
	head, last3 := s[:len(s)-3], s[len(s)-3:]
	var out []byte
	for i := range len(head) {
		if i > 0 && (len(head)-i)%2 == 0 {
			out = append(out, ',')
		}
		out = append(out, head[i])
	}
	return string(out) + "," + last3
}
