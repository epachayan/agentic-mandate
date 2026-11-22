package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/epachayan/agentic-mandate/gateway/internal/model"
	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/problem"
)

// notificationClaimTTL is how long a "sending" claim blocks a retry of the same notification.
const notificationClaimTTL = 2 * time.Minute

// maxNotificationRunes bounds the text of one notification.
const maxNotificationRunes = 2000

// defaultEmailSubject is used when a notification names none.
const defaultEmailSubject = "Update from your Mandate assistant"

// Delivery results per channel (docs/api.md).
const (
	resultSent        = "sent"
	resultFailed      = "failed"
	resultDuplicate   = "duplicate"
	resultUnavailable = "unavailable"
)

var waIDRe = regexp.MustCompile(`^[0-9]{6,15}$`)

// errStoreUnavailable means a notification claim could not be read or written.
var errStoreUnavailable = errors.New("store unavailable")

// notifyRequest is the body of POST /v1/notifications.
type notifyRequest struct {
	IdempotencyKey string   `json:"idempotency_key"`
	Text           string   `json:"text"`
	EmailSubject   string   `json:"email_subject"`
	Channels       []string `json:"channels"`
}

// notify handles POST /v1/notifications: send text to the user on each named channel, at most once
// per idempotency key and channel. Recipients come only from the token's verified claims.
func (s *Server) notify(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	var req notifyRequest
	if err := decodeStrict(r, &req); err != nil {
		problem.Write(w, r, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	if !idempotencyKeyRe.MatchString(req.IdempotencyKey) || req.Text == "" || len([]rune(req.Text)) > maxNotificationRunes || len(req.Channels) == 0 {
		problem.Write(w, r, http.StatusUnprocessableEntity, "invalid_request", "idempotency_key, text (1-2000) and channels are required")
		return
	}
	results := map[string]string{}
	failed := false
	for _, channel := range dedupe(req.Channels) {
		to, send, known := s.channelSender(channel, principal, req)
		if !known {
			problem.Write(w, r, http.StatusUnprocessableEntity, "invalid_channel", "unknown channel "+channel)
			return
		}
		if to == "" {
			results[channel] = resultUnavailable
			continue
		}
		result, err := s.deliverOnce(r.Context(), principal.Subject, req.IdempotencyKey+":"+channel, send)
		if err != nil {
			problem.Write(w, r, http.StatusServiceUnavailable, "store_unavailable", "try again")
			return
		}
		if result == resultFailed {
			slog.WarnContext(r.Context(), "notification failed", "channel", channel)
			failed = true
		}
		results[channel] = result
	}
	status := http.StatusOK
	if failed {
		status = http.StatusBadGateway
	}
	writeJSON(w, status, map[string]any{"results": results})
}

// channelSender returns the verified recipient for channel ("" when the token has none) and how to
// send to it; known is false for an unknown channel.
func (s *Server) channelSender(channel string, principal auth.Principal, req notifyRequest) (to string, send func(context.Context) error, known bool) {
	switch channel {
	case "whatsapp":
		if principal.PhoneVerified {
			to = principal.Phone
		}
		return to, func(ctx context.Context) error { _, err := s.WhatsApp.Notify(ctx, to, req.Text); return err }, true
	case "email":
		if principal.EmailVerified {
			to = principal.Email
		}
		subject := req.EmailSubject
		if subject == "" {
			subject = defaultEmailSubject
		}
		return to, func(ctx context.Context) error {
			return s.Mailer.Send(ctx, to, subject, req.Text, req.IdempotencyKey+":email")
		}, true
	}
	return "", nil, false
}

// deliverOnce claims (subject, key), sends and records the outcome. It returns resultDuplicate when
// another request holds or completed the claim, and errStoreUnavailable when the claim fails.
func (s *Server) deliverOnce(ctx context.Context, subject, key string, send func(context.Context) error) (string, error) {
	ok, err := s.Store.ClaimNotification(ctx, subject, key, s.Now(), notificationClaimTTL)
	if err != nil {
		return "", errStoreUnavailable
	}
	if !ok {
		return resultDuplicate, nil
	}
	if err := send(ctx); err != nil {
		slog.WarnContext(ctx, "notification send failed", "key", key, "err", err)
		_ = s.Store.FinishNotification(ctx, subject, key, model.NotificationFailed)
		return resultFailed, nil
	}
	_ = s.Store.FinishNotification(ctx, subject, key, model.NotificationSent)
	return resultSent, nil
}

// linkInviteRequest is the body of POST /v1/system/link-invites.
type linkInviteRequest struct {
	WaID string `json:"wa_id"`
	URL  string `json:"url"`
}

// linkInvite handles POST /v1/system/link-invites (scope channel:system): a WhatsApp invite to link
// an account, only to a URL under the configured link base, at most once per number and URL.
func (s *Server) linkInvite(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	var req linkInviteRequest
	if err := decodeStrict(r, &req); err != nil {
		problem.Write(w, r, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	if !waIDRe.MatchString(req.WaID) || s.LinkBaseURL == "" || !strings.HasPrefix(req.URL, s.LinkBaseURL) || len(req.URL) > 1024 {
		problem.Write(w, r, http.StatusUnprocessableEntity, "invalid_request", "wa_id must be digits and url must be under the configured link base")
		return
	}
	sum := sha256.Sum256([]byte(req.URL))
	key := "link:" + req.WaID + ":" + hex.EncodeToString(sum[:8])
	result, err := s.deliverOnce(r.Context(), principal.Subject, key, func(ctx context.Context) error {
		_, err := s.WhatsApp.LinkInvite(ctx, req.WaID, req.URL)
		return err
	})
	switch {
	case err != nil:
		problem.Write(w, r, http.StatusServiceUnavailable, "store_unavailable", "try again")
	case result == resultFailed:
		problem.Write(w, r, http.StatusBadGateway, "not_delivered", "link invite not delivered")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": result})
	}
}
