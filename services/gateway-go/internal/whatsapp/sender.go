package whatsapp

import (
	"context"
	"errors"
	"time"

	"github.com/epachayan/agentic-mandate/gateway/internal/model"
)

// Messenger is the Graph API surface the gateway uses; *Client implements it, tests fake it.
type Messenger interface {
	SendText(ctx context.Context, to, body string) (string, error)
	SendButtons(ctx context.Context, to, body string, buttons []Button) (string, error)
	SendTemplate(ctx context.Context, to, name, lang string, bodyParams, quickReplyPayloads []string) (string, error)
}

// Templates names the pre-approved message templates used outside the 24 h window.
// Each must be registered in WhatsApp Manager with the body variables documented here.
type Templates struct {
	Language     string // e.g. "en"
	Notification string // body: {{1}} = message text
	Approval     string // body: {{1}} = amount, {{2}} = payee, {{3}} = reference, {{4}} = expiry; 2 quick replies
	LinkAccount  string // body: {{1}} = link URL
}

// Sender picks free-form or template delivery from the user's service window.
type Sender struct {
	API     Messenger
	Windows interface {
		LastInbound(context.Context, string) (time.Time, error)
	}
	Templates Templates
	Now       func() time.Time
}

func (s Sender) inWindow(ctx context.Context, to string) (bool, error) {
	last, err := s.Windows.LastInbound(ctx, to)
	if errors.Is(err, model.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return InWindow(last, s.Now()), nil
}

// Notify sends text, falling back to the notification template outside the window.
func (s Sender) Notify(ctx context.Context, to, text string) (string, error) {
	ok, err := s.inWindow(ctx, to)
	if err != nil {
		return "", err
	}
	if ok {
		return s.API.SendText(ctx, to, text)
	}
	return s.API.SendTemplate(ctx, to, s.Templates.Notification, s.Templates.Language, []string{truncate(text, 1000)}, nil)
}

// Prompt sends an approval prompt with buttons; outside the window the approval template carries
// the same button payloads as quick replies.
func (s Sender) Prompt(ctx context.Context, to, body string, buttons []Button, templateParams []string) (string, error) {
	ok, err := s.inWindow(ctx, to)
	if err != nil {
		return "", err
	}
	if ok {
		return s.API.SendButtons(ctx, to, body, buttons)
	}
	payloads := make([]string, len(buttons))
	for i, b := range buttons {
		payloads[i] = b.ID
	}
	return s.API.SendTemplate(ctx, to, s.Templates.Approval, s.Templates.Language, templateParams, payloads)
}

// LinkInvite always uses the link template: the user may never have messaged us from this number
// through a linked account, and the URL must not be free text the caller controls.
func (s Sender) LinkInvite(ctx context.Context, to, url string) (string, error) {
	ok, err := s.inWindow(ctx, to)
	if err != nil {
		return "", err
	}
	if ok {
		return s.API.SendText(ctx, to, "To let me act for you, link your account (valid 10 minutes): "+url)
	}
	return s.API.SendTemplate(ctx, to, s.Templates.LinkAccount, s.Templates.Language, []string{url}, nil)
}
