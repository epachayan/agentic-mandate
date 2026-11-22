package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/epachayan/agentic-mandate/gateway/internal/approval"
	"github.com/epachayan/agentic-mandate/gateway/internal/canon"
	"github.com/epachayan/agentic-mandate/gateway/internal/model"
	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/problem"
)

var idempotencyKeyRe = regexp.MustCompile(`^[A-Za-z0-9_\-:.]{8,255}$`)

// createApprovalRequest is the body of POST /v1/approvals (docs/api.md).
type createApprovalRequest struct {
	CorrelationID string          `json:"correlation_id"`
	Intent        json.RawMessage `json:"intent"`
	Display       model.Display   `json:"display"`
	TTLSeconds    int             `json:"ttl_seconds"`
}

// createApproval handles POST /v1/approvals: record the approval and send the WhatsApp prompt.
func (s *Server) createApproval(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	key := r.Header.Get("Idempotency-Key")
	if !idempotencyKeyRe.MatchString(key) {
		problem.Write(w, r, http.StatusBadRequest, "idempotency_key_required", "Idempotency-Key header: 8-255 of [A-Za-z0-9_-:.]")
		return
	}
	var req createApprovalRequest
	if err := decodeStrict(r, &req); err != nil {
		problem.Write(w, r, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	intent, err := canon.ParseIntent(req.Intent)
	if err != nil {
		problem.Write(w, r, http.StatusUnprocessableEntity, "invalid_intent", err.Error())
		return
	}
	created, err := s.Approvals.Create(r.Context(), principal, key, approval.CreateRequest{CorrelationID: req.CorrelationID,
		Intent: intent, Display: req.Display, TTLSeconds: req.TTLSeconds})
	if err != nil {
		writeApprovalError(w, r, created, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"approval_id": created.ID, "intent_hash": created.IntentHash, "status": created.Status, "expires_at": created.ExpiresAt.Format(time.RFC3339),
	})
}

// writeApprovalError maps an approval.Create error to its problem type. An approval that was
// recorded but whose prompt failed answers 502 so the caller retries with the same key.
func writeApprovalError(w http.ResponseWriter, r *http.Request, recorded model.Approval, err error) {
	switch {
	case errors.Is(err, approval.ErrIdempotencyReuse):
		problem.Write(w, r, http.StatusUnprocessableEntity, "idempotency_key_reused", err.Error())
	case errors.Is(err, approval.ErrPhoneNotVerified):
		problem.Write(w, r, http.StatusForbidden, "phone_not_verified", err.Error())
	case errors.Is(err, approval.ErrSubjectMismatch):
		problem.Write(w, r, http.StatusForbidden, "subject_mismatch", err.Error())
	case errors.Is(err, approval.ErrBadTTL), errors.Is(err, canon.ErrInvalidIntent):
		problem.Write(w, r, http.StatusUnprocessableEntity, "invalid_request", err.Error())
	case recorded.ID != "":
		problem.Write(w, r, http.StatusBadGateway, "prompt_not_delivered", "approval recorded but the WhatsApp prompt failed; retry with the same Idempotency-Key")
	default:
		problem.Write(w, r, http.StatusInternalServerError, "internal", "could not create approval")
		slog.ErrorContext(r.Context(), "create approval", "err", err)
	}
}
