package whatsapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Client sends messages through the Graph API.
type Client struct {
	BaseURL       string // https://graph.facebook.com
	APIVersion    string // v21.0
	PhoneNumberID string
	Token         string // system-user access token, from the secret store
	HTTP          *http.Client

	global   *rate.Limiter
	mu       sync.Mutex
	perPeer  map[string]*peerLimiter
	maxRetry int
}

type peerLimiter struct {
	l    *rate.Limiter
	used time.Time
}

// NewClient applies Cloud API throughput defaults: a business-number limit (80 msg/s by
// default) and the pair rate limit of roughly one message per 6 s to the same user, with a small
// burst so an approval prompt and its follow-up are not serialised.
func NewClient(baseURL, version, phoneNumberID, token string, perSecond float64) *Client {
	if perSecond <= 0 {
		perSecond = 80
	}
	return &Client{
		BaseURL: baseURL, APIVersion: version, PhoneNumberID: phoneNumberID, Token: token,
		HTTP:    &http.Client{Timeout: 10 * time.Second},
		global:  rate.NewLimiter(rate.Limit(perSecond), int(perSecond)),
		perPeer: map[string]*peerLimiter{}, maxRetry: 3,
	}
}

// APIError is an error returned by the Graph API.
type APIError struct {
	HTTPStatus int
	Code       int    `json:"code"`
	Subcode    int    `json:"error_subcode"`
	Message    string `json:"message"`
	FBTraceID  string `json:"fbtrace_id"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("whatsapp: HTTP %d code %d: %s", e.HTTPStatus, e.Code, e.Message)
}

// Retryable reports throttling and transient server errors.
func (e *APIError) Retryable() bool {
	switch e.Code {
	case 4, 80007, 130429, 131056, 131000, 2, 1:
		return true
	}
	return e.HTTPStatus == http.StatusTooManyRequests || e.HTTPStatus >= 500
}

// ErrOutsideWindow means free-form content was requested for a user outside the 24 h window.
var ErrOutsideWindow = errors.New("whatsapp: outside the 24h customer service window; use a template")

// Button is a reply button (max 3 per message, title max 20 chars).
type Button struct{ ID, Title string }

// SendText sends a free-form text. Only valid inside the service window.
func (c *Client) SendText(ctx context.Context, to, body string) (string, error) {
	return c.send(ctx, to, map[string]any{
		"messaging_product": "whatsapp", "recipient_type": "individual", "to": to, "type": "text",
		"text": map[string]any{"preview_url": false, "body": truncate(body, 4096)},
	})
}

// SendButtons sends an interactive reply-button message. Only valid inside the service window.
func (c *Client) SendButtons(ctx context.Context, to, body string, buttons []Button) (string, error) {
	bs := make([]map[string]any, 0, len(buttons))
	for _, b := range buttons {
		bs = append(bs, map[string]any{"type": "reply", "reply": map[string]any{"id": b.ID, "title": truncate(b.Title, 20)}})
	}
	return c.send(ctx, to, map[string]any{
		"messaging_product": "whatsapp", "recipient_type": "individual", "to": to, "type": "interactive",
		"interactive": map[string]any{"type": "button", "body": map[string]any{"text": truncate(body, 1024)}, "action": map[string]any{"buttons": bs}},
	})
}

// SendTemplate sends a pre-approved template; body parameters fill {{1}}, {{2}}, ...
// quickReplyPayloads fill the template's quick-reply buttons in order.
func (c *Client) SendTemplate(ctx context.Context, to, name, lang string, bodyParams []string, quickReplyPayloads []string) (string, error) {
	var comps []map[string]any
	if len(bodyParams) > 0 {
		ps := make([]map[string]any, 0, len(bodyParams))
		for _, p := range bodyParams {
			ps = append(ps, map[string]any{"type": "text", "text": p})
		}
		comps = append(comps, map[string]any{"type": "body", "parameters": ps})
	}
	for i, payload := range quickReplyPayloads {
		comps = append(comps, map[string]any{
			"type": "button", "sub_type": "quick_reply", "index": strconv.Itoa(i),
			"parameters": []map[string]any{{"type": "payload", "payload": payload}},
		})
	}
	tmpl := map[string]any{"name": name, "language": map[string]any{"code": lang}}
	if len(comps) > 0 {
		tmpl["components"] = comps
	}
	return c.send(ctx, to, map[string]any{"messaging_product": "whatsapp", "to": to, "type": "template", "template": tmpl})
}

func (c *Client) peer(to string) *rate.Limiter {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	p, ok := c.perPeer[to]
	if !ok {
		if len(c.perPeer) > 10000 { // bounded: drop idle limiters
			for k, v := range c.perPeer {
				if now.Sub(v.used) > time.Minute {
					delete(c.perPeer, k)
				}
			}
		}
		p = &peerLimiter{l: rate.NewLimiter(rate.Every(6*time.Second), 3)}
		c.perPeer[to] = p
	}
	p.used = now
	return p.l
}

func (c *Client) send(ctx context.Context, to string, body map[string]any) (string, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	if err := c.peer(to).Wait(ctx); err != nil {
		return "", err
	}
	var lastErr error
	for attempt := 0; attempt <= c.maxRetry; attempt++ {
		if attempt > 0 {
			d := time.Duration(250*(1<<attempt)) * time.Millisecond
			d += time.Duration(rand.Int64N(int64(d / 2)))
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(d):
			}
		}
		if err := c.global.Wait(ctx); err != nil {
			return "", err
		}
		id, err := c.post(ctx, raw)
		if err == nil {
			return id, nil
		}
		lastErr = err
		var apiErr *APIError
		if errors.As(err, &apiErr) && !apiErr.Retryable() {
			return "", err
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	return "", lastErr
}

func (c *Client) post(ctx context.Context, raw []byte) (string, error) {
	url := fmt.Sprintf("%s/%s/%s/messages", c.BaseURL, c.APIVersion, c.PhoneNumberID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err // network errors are retried
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var wrap struct {
			Error APIError `json:"error"`
		}
		_ = json.Unmarshal(data, &wrap)
		wrap.Error.HTTPStatus = resp.StatusCode
		return "", &wrap.Error
	}
	var ok struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(data, &ok); err != nil || len(ok.Messages) == 0 {
		return "", fmt.Errorf("whatsapp: unexpected response %s", truncate(string(data), 200))
	}
	return ok.Messages[0].ID, nil
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// InWindow reports whether a free-form message may be sent given the last inbound time.
func InWindow(lastInbound, now time.Time) bool {
	return !lastInbound.IsZero() && now.Sub(lastInbound) < 24*time.Hour-5*time.Minute
}
