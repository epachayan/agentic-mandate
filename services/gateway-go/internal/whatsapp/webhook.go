// Package whatsapp implements the WhatsApp Business Cloud API: webhook verification and parsing,
// and outbound messages with the 24 h service-window rule and rate limits.
package whatsapp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// VerifySignature checks X-Hub-Signature-256 ("sha256=<hex HMAC-SHA256(app secret, raw body)>")
// in constant time. The raw body must be the exact bytes received.
func VerifySignature(appSecret []byte, rawBody []byte, header string) bool {
	hexSig, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	got, err := hex.DecodeString(hexSig)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, appSecret)
	mac.Write(rawBody)
	return hmac.Equal(got, mac.Sum(nil))
}

// Payload is the subset of the webhook notification the gateway uses.
type Payload struct {
	Object string `json:"object"`
	Entry  []struct {
		ID      string `json:"id"`
		Changes []struct {
			Field string `json:"field"`
			Value struct {
				MessagingProduct string `json:"messaging_product"`
				Metadata         struct {
					PhoneNumberID string `json:"phone_number_id"`
				} `json:"metadata"`
				Messages []rawMessage `json:"messages"`
				Statuses []Status     `json:"statuses"`
			} `json:"value"`
		} `json:"changes"`
	} `json:"entry"`
}

type rawMessage struct {
	From      string `json:"from"`
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Type      string `json:"type"`
	Text      *struct {
		Body string `json:"body"`
	} `json:"text"`
	Interactive *struct {
		Type        string `json:"type"`
		ButtonReply *struct {
			ID    string `json:"id"`
			Title string `json:"title"`
		} `json:"button_reply"`
	} `json:"interactive"`
	Button *struct {
		Payload string `json:"payload"`
		Text    string `json:"text"`
	} `json:"button"`
}

// Status is a delivery receipt for an outbound message.
type Status struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	RecipientID string `json:"recipient_id"`
	Timestamp   string `json:"timestamp"`
	Errors      []struct {
		Code  int    `json:"code"`
		Title string `json:"title"`
	} `json:"errors"`
}

// Kind classifies an inbound message.
type Kind int

// Message kinds.
const (
	KindText Kind = iota
	KindButton
	KindUnsupported
)

// Message is a normalised inbound message.
type Message struct {
	ID            string
	From          string
	PhoneNumberID string
	At            time.Time
	Kind          Kind
	Text          string
	ButtonID      string // interactive button_reply.id or template quick-reply payload
}

// ErrNotWhatsApp is returned for payloads of another object type.
var ErrNotWhatsApp = errors.New("not a whatsapp_business_account payload")

// Parse decodes a verified webhook body into messages and statuses. Messages addressed to a
// phone number id other than ours are dropped (one app can front several numbers).
func Parse(body []byte, phoneNumberID string) ([]Message, []Status, error) {
	var p Payload
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, nil, err
	}
	if p.Object != "whatsapp_business_account" {
		return nil, nil, ErrNotWhatsApp
	}
	var msgs []Message
	var statuses []Status
	for _, e := range p.Entry {
		for _, c := range e.Changes {
			if c.Field != "messages" {
				continue
			}
			v := c.Value
			if phoneNumberID != "" && v.Metadata.PhoneNumberID != phoneNumberID {
				continue
			}
			statuses = append(statuses, v.Statuses...)
			for _, m := range v.Messages {
				if m.ID == "" || m.From == "" {
					continue
				}
				out := Message{ID: m.ID, From: m.From, PhoneNumberID: v.Metadata.PhoneNumberID, At: unix(m.Timestamp), Kind: KindUnsupported}
				switch {
				case m.Type == "text" && m.Text != nil:
					out.Kind, out.Text = KindText, m.Text.Body
				case m.Type == "interactive" && m.Interactive != nil && m.Interactive.ButtonReply != nil:
					out.Kind, out.ButtonID = KindButton, m.Interactive.ButtonReply.ID
				case m.Type == "button" && m.Button != nil:
					out.Kind, out.ButtonID = KindButton, m.Button.Payload
				}
				msgs = append(msgs, out)
			}
		}
	}
	return msgs, statuses, nil
}

func unix(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return time.Now().UTC()
	}
	return time.Unix(n, 0).UTC()
}
