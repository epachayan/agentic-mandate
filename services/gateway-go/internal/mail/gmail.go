// Package mail connects a user's Gmail (read-only) and reads bill emails for the orchestrator.
//
// The gateway, not the orchestrator, holds Google credentials: the agent only ever sees message
// text, and a compromised orchestrator cannot exfiltrate a mailbox token.
package mail

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/epachayan/agentic-mandate/gateway/internal/keys"
	"github.com/epachayan/agentic-mandate/gateway/internal/model"
)

// ScopeGmailReadonly is the only Google scope the gateway asks for.
const ScopeGmailReadonly = "https://www.googleapis.com/auth/gmail.readonly"

// Gmail is the connector.
type Gmail struct {
	OAuth   oauth2.Config // Endpoint = google.Endpoint in production
	APIBase string        // https://gmail.googleapis.com
	Store   model.CredentialStore
	Keyring *keys.Keyring
	HTTP    *http.Client
	Now     func() time.Time
}

// ErrNotConnected means the user has not connected Gmail yet.
var ErrNotConnected = errors.New("gmail is not connected for this user")

// StartConnect begins an authorisation-code + PKCE flow and returns the URL to send the user.
func (g *Gmail) StartConnect(ctx context.Context, subject string) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	state := base64.RawURLEncoding.EncodeToString(b[:])
	verifier := oauth2.GenerateVerifier()
	if err := g.Store.PutOAuthState(ctx, model.OAuthState{State: state, Subject: subject, Verifier: verifier, ExpiresAt: g.Now().Add(10 * time.Minute)}); err != nil {
		return "", err
	}
	return g.OAuth.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("prompt", "consent"), oauth2.SetAuthURLParam("include_granted_scopes", "true")), nil
}

// FinishConnect handles the redirect: it consumes the single-use state, exchanges the code with
// the PKCE verifier and stores the refresh token encrypted for that subject.
func (g *Gmail) FinishConnect(ctx context.Context, state, code string) (string, error) {
	st, err := g.Store.TakeOAuthState(ctx, state, g.Now())
	if err != nil {
		return "", fmt.Errorf("unknown or expired state")
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, g.HTTP)
	tok, err := g.OAuth.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return "", fmt.Errorf("code exchange failed: %w", err)
	}
	if tok.RefreshToken == "" {
		return "", errors.New("google returned no refresh token (offline access not granted)")
	}
	if scope, _ := tok.Extra("scope").(string); scope != "" && !strings.Contains(scope, ScopeGmailReadonly) {
		return "", errors.New("gmail.readonly was not granted")
	}
	sealed, err := g.Keyring.Seal([]byte(tok.RefreshToken), st.Subject)
	if err != nil {
		return "", err
	}
	return st.Subject, g.Store.PutGoogleCredential(ctx, model.GoogleCredential{
		Subject: st.Subject, SealedRefresh: sealed, KeyID: g.Keyring.ActiveID(), Scopes: ScopeGmailReadonly, UpdatedAt: g.Now(),
	})
}

func (g *Gmail) client(ctx context.Context, subject string) (*http.Client, error) {
	cred, err := g.Store.GetGoogleCredential(ctx, subject)
	if errors.Is(err, model.ErrNotFound) {
		return nil, ErrNotConnected
	}
	if err != nil {
		return nil, err
	}
	refresh, err := g.Keyring.Open(cred.SealedRefresh, subject)
	if err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, g.HTTP)
	src := g.OAuth.TokenSource(ctx, &oauth2.Token{RefreshToken: string(refresh)})
	tok, err := src.Token()
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.ErrorCode == "invalid_grant" {
			return nil, ErrNotConnected // revoked by the user; they must reconnect
		}
		return nil, err
	}
	if tok.RefreshToken != "" && tok.RefreshToken != string(refresh) {
		if sealed, err := g.Keyring.Seal([]byte(tok.RefreshToken), subject); err == nil {
			cred.SealedRefresh, cred.KeyID, cred.UpdatedAt = sealed, g.Keyring.ActiveID(), g.Now()
			_ = g.Store.PutGoogleCredential(ctx, cred)
		}
	}
	return oauth2.NewClient(ctx, oauth2.StaticTokenSource(tok)), nil
}

// Summary is a search hit.
type Summary struct {
	ID         string `json:"id"`
	From       string `json:"from"`
	Subject    string `json:"subject"`
	ReceivedAt string `json:"received_at"`
	Snippet    string `json:"snippet"`
}

// Message is a full message reduced to text.
type Message struct {
	Summary
	Text      string `json:"text"`
	Truncated bool   `json:"truncated"`
}

const maxBody = 64 << 10

var safeQuery = regexp.MustCompile(`^[\p{L}\p{N} _:\-."'()@/|]{1,256}$`)

// Search lists up to max messages matching a Gmail query.
func (g *Gmail) Search(ctx context.Context, subject, query string, limit int) ([]Summary, error) {
	if !safeQuery.MatchString(query) {
		return nil, fmt.Errorf("query contains unsupported characters")
	}
	limit = min(max(limit, 1), 20)
	c, err := g.client(ctx, subject)
	if err != nil {
		return nil, err
	}
	var list struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	q := url.Values{"q": {query}, "maxResults": {fmt.Sprint(limit)}}
	if err := g.get(ctx, c, "/gmail/v1/users/me/messages?"+q.Encode(), &list); err != nil {
		return nil, err
	}
	out := make([]Summary, 0, len(list.Messages))
	for _, m := range list.Messages {
		var msg gmailMessage
		if err := g.get(ctx, c, "/gmail/v1/users/me/messages/"+url.PathEscape(m.ID)+"?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date", &msg); err != nil {
			return nil, err
		}
		out = append(out, msg.summary())
	}
	return out, nil
}

// Get returns one message as text.
func (g *Gmail) Get(ctx context.Context, subject, id string) (Message, error) {
	if id == "" || len(id) > 64 || strings.ContainsAny(id, "/?#") {
		return Message{}, fmt.Errorf("invalid message id")
	}
	c, err := g.client(ctx, subject)
	if err != nil {
		return Message{}, err
	}
	var msg gmailMessage
	if err := g.get(ctx, c, "/gmail/v1/users/me/messages/"+url.PathEscape(id)+"?format=full", &msg); err != nil {
		return Message{}, err
	}
	text := msg.Payload.text()
	out := Message{Summary: msg.summary(), Text: text}
	if len(out.Text) > maxBody {
		out.Text, out.Truncated = out.Text[:maxBody], true
	}
	return out, nil
}

// ErrUpstream wraps Gmail API failures.
var ErrUpstream = errors.New("gmail upstream error")

func (g *Gmail) get(ctx context.Context, c *http.Client, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.APIBase+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUpstream, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return model.ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", ErrUpstream, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(into)
}

type gmailMessage struct {
	ID           string    `json:"id"`
	Snippet      string    `json:"snippet"`
	InternalDate string    `json:"internalDate"`
	Payload      gmailPart `json:"payload"`
}

type gmailPart struct {
	MimeType string `json:"mimeType"`
	Headers  []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"headers"`
	Body struct {
		Data string `json:"data"`
	} `json:"body"`
	Parts []gmailPart `json:"parts"`
}

func (m gmailMessage) summary() Summary {
	s := Summary{ID: m.ID, Snippet: html.UnescapeString(m.Snippet)}
	dec := new(mime.WordDecoder)
	for _, h := range m.Payload.Headers {
		v, err := dec.DecodeHeader(h.Value)
		if err != nil {
			v = h.Value
		}
		switch strings.ToLower(h.Name) {
		case "from":
			s.From = v
		case "subject":
			s.Subject = v
		}
	}
	var ms int64
	if _, err := fmt.Sscan(m.InternalDate, &ms); err == nil && ms > 0 {
		s.ReceivedAt = time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}
	return s
}

// text prefers text/plain anywhere in the tree, falling back to stripped text/html.
func (p gmailPart) text() string {
	if plain := p.find("text/plain"); plain != "" {
		return plain
	}
	return htmlToText(p.find("text/html"))
}

func (p gmailPart) find(mimeType string) string {
	if strings.EqualFold(p.MimeType, mimeType) && p.Body.Data != "" {
		raw, err := base64.URLEncoding.DecodeString(p.Body.Data)
		if err != nil {
			raw, err = base64.RawURLEncoding.DecodeString(p.Body.Data)
		}
		if err == nil {
			return string(raw)
		}
	}
	for _, c := range p.Parts {
		if s := c.find(mimeType); s != "" {
			return s
		}
	}
	return ""
}

var (
	tagRe    = regexp.MustCompile(`(?s)<(script|style)[^>]*>.*?</(script|style)>|<[^>]+>`)
	spacesRe = regexp.MustCompile(`[ \t]+`)
	blankRe  = regexp.MustCompile(`\n{3,}`)
	blockRe  = regexp.MustCompile(`(?i)<(br|/p|/div|/tr|/li|/h[1-6])[^>]*>`)
)

func htmlToText(s string) string {
	s = blockRe.ReplaceAllString(s, "\n")
	s = tagRe.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = spacesRe.ReplaceAllString(s, " ")
	return strings.TrimSpace(blankRe.ReplaceAllString(s, "\n\n"))
}
