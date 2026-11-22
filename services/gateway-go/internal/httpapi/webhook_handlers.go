package httpapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/epachayan/agentic-mandate/gateway/internal/approval"
	"github.com/epachayan/agentic-mandate/gateway/internal/events"
	"github.com/epachayan/agentic-mandate/gateway/internal/model"
	"github.com/epachayan/agentic-mandate/gateway/internal/whatsapp"
)

// maxWebhookBytes bounds a WhatsApp webhook body.
const maxWebhookBytes = 1 << 20

// maxInboundTextRunes bounds the text forwarded from one inbound message.
const maxInboundTextRunes = 4096

// verifyWebhook answers Meta's subscription challenge when the verify token matches.
func (s *Server) verifyWebhook(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("hub.mode") != "subscribe" || q.Get("hub.verify_token") == "" || !constantTimeEq(q.Get("hub.verify_token"), s.VerifyToken) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, q.Get("hub.challenge"))
}

// receiveWebhook verifies the signature, then records each message once. A storage failure answers
// 500 so Meta retries; a signed but unparseable body is acknowledged so Meta does not retry forever.
func (s *Server) receiveWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBytes))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if !whatsapp.VerifySignature(s.AppSecret, body, r.Header.Get("X-Hub-Signature-256")) {
		if s.WebhookRejected != nil {
			s.WebhookRejected.Add(r.Context(), 1)
		}
		slog.WarnContext(r.Context(), "webhook signature rejected", "remote", r.RemoteAddr)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	msgs, statuses, err := whatsapp.Parse(body, s.PhoneNumberID)
	if err != nil {
		slog.ErrorContext(r.Context(), "unparseable signed webhook", "err", err)
		w.WriteHeader(http.StatusOK)
		return
	}
	logFailedDeliveries(r.Context(), statuses)
	for _, m := range msgs {
		if err := s.handleMessage(r.Context(), m); err != nil {
			slog.ErrorContext(r.Context(), "webhook message not stored; asking Meta to retry", "wamid", m.ID, "err", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

func logFailedDeliveries(ctx context.Context, statuses []whatsapp.Status) {
	for _, st := range statuses {
		if len(st.Errors) > 0 {
			slog.WarnContext(ctx, "outbound message failed", "wamid", st.ID, "code", st.Errors[0].Code, "title", st.Errors[0].Title)
		}
	}
}

// handleMessage routes an approval button reply to the approval service and records anything else
// as an inbound message event (deduplicated by message id).
func (s *Server) handleMessage(ctx context.Context, m whatsapp.Message) error {
	if s.WebhookMessages != nil {
		s.WebhookMessages.Add(ctx, 1)
	}
	if m.Kind == whatsapp.KindButton && approval.IsApprovalButton(m.ButtonID) {
		return s.Approvals.HandleReply(ctx, m.ID, m.From, m.ButtonID)
	}
	data := events.MessageReceived{Channel: "whatsapp", MessageID: m.ID, WaID: m.From, Kind: "unsupported", ReceivedAt: m.At.Format(time.RFC3339)}
	if m.Kind == whatsapp.KindText {
		data.Kind, data.Text = "text", truncateRunes(m.Text, maxInboundTextRunes)
	}
	evt, err := events.Build(ctx, events.SubjectInbound, events.TypeMessageReceived, m.ID, "", m.At, data)
	if err != nil {
		return err
	}
	err = s.Store.RecordInbound(ctx, m.ID, m.From, m.At, &evt)
	if errors.Is(err, model.ErrDuplicate) {
		return nil
	}
	return err
}
