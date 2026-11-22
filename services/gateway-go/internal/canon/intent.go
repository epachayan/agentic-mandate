// Package canon implements the canonical payment intent defined in contracts/canonical-intent.md.
//
// The hash is the identity that the gateway (approvals), the orchestrator and the bank agent
// (execution, receipts) agree on, so this file is held to golden vectors shared with the Python
// and C# implementations.
package canon

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Intent is the payment a user approves and the bank agent executes. All members are strings.
type Intent struct {
	Amount    string `json:"amount"`
	Currency  string `json:"currency"`
	MandateID string `json:"mandate_id"`
	PayeeID   string `json:"payee_id"`
	Reference string `json:"reference"`
	Subject   string `json:"subject"`
}

var (
	amountRe   = regexp.MustCompile(`^(0|[1-9][0-9]{0,11})\.[0-9]{2}$`)
	currencyRe = regexp.MustCompile(`^[A-Z]{3}$`)

	members = map[string]struct{}{
		"amount": {}, "currency": {}, "mandate_id": {}, "payee_id": {}, "reference": {}, "subject": {},
	}
)

// ErrInvalidIntent wraps every validation failure.
var ErrInvalidIntent = errors.New("invalid intent")

// ParseIntent decodes a JSON object strictly: exactly the six members, every one a string,
// then validates it. Unknown members and non-string values are rejected rather than ignored.
func ParseIntent(raw []byte) (Intent, error) {
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(raw, &generic); err != nil {
		return Intent{}, fmt.Errorf("%w: not a JSON object", ErrInvalidIntent)
	}
	return FromMap(generic)
}

// FromMap builds an Intent from already-decoded members.
func FromMap(m map[string]json.RawMessage) (Intent, error) {
	values := make(map[string]string, len(m))
	for k, v := range m {
		if _, ok := members[k]; !ok {
			return Intent{}, fmt.Errorf("%w: unknown member %q", ErrInvalidIntent, k)
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return Intent{}, fmt.Errorf("%w: member %q must be a string", ErrInvalidIntent, k)
		}
		values[k] = s
	}
	for k := range members {
		if _, ok := values[k]; !ok {
			return Intent{}, fmt.Errorf("%w: missing member %q", ErrInvalidIntent, k)
		}
	}
	in := Intent{
		Amount: values["amount"], Currency: values["currency"], MandateID: values["mandate_id"],
		PayeeID: values["payee_id"], Reference: values["reference"], Subject: values["subject"],
	}
	return in, in.Validate()
}

// Validate applies the rules from the contract.
func (in Intent) Validate() error {
	if !amountRe.MatchString(in.Amount) || in.Amount == "0.00" {
		return fmt.Errorf("%w: amount must be a positive decimal with two fraction digits", ErrInvalidIntent)
	}
	if !currencyRe.MatchString(in.Currency) {
		return fmt.Errorf("%w: currency must be an ISO 4217 code", ErrInvalidIntent)
	}
	if err := lengthBetween("mandate_id", in.MandateID, 1, 128); err != nil {
		return err
	}
	if err := lengthBetween("payee_id", in.PayeeID, 1, 128); err != nil {
		return err
	}
	if err := lengthBetween("subject", in.Subject, 1, 255); err != nil {
		return err
	}
	if err := lengthBetween("reference", in.Reference, 1, 35); err != nil {
		return err
	}
	for _, r := range in.Reference {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: reference contains a control character", ErrInvalidIntent)
		}
	}
	return nil
}

func lengthBetween(name, v string, lo, hi int) error {
	if !utf8.ValidString(v) {
		return fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalidIntent, name)
	}
	n := utf8.RuneCountInString(v)
	if n < lo || n > hi {
		return fmt.Errorf("%w: %s must be %d-%d characters", ErrInvalidIntent, name, lo, hi)
	}
	return nil
}

// Map returns the intent as a flat member map.
func (in Intent) Map() map[string]string {
	return map[string]string{
		"amount": in.Amount, "currency": in.Currency, "mandate_id": in.MandateID,
		"payee_id": in.PayeeID, "reference": in.Reference, "subject": in.Subject,
	}
}

// Hash returns base64url_nopad(SHA-256(JCS(intent))).
func (in Intent) Hash() string { return HashMap(in.Map()) }

// HashMap hashes an arbitrary flat string map with the same canonicalisation. Exposed for the
// golden-vector tests, which include inputs that fail validation.
func HashMap(m map[string]string) string {
	sum := sha256.Sum256([]byte(CanonicalMap(m)))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// CanonicalMap is RFC 8785 JCS restricted to a flat object of strings.
func CanonicalMap(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys) // keys are ASCII, so byte order equals the UTF-16 order JCS requires
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		writeString(&b, k)
		b.WriteByte(':')
		writeString(&b, m[k])
	}
	b.WriteByte('}')
	return b.String()
}

const hexdigits = "0123456789abcdef"

func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexdigits[r>>4])
				b.WriteByte(hexdigits[r&0xf])
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// AmountMinor converts the decimal amount into minor units (two fraction digits).
func (in Intent) AmountMinor() (int64, error) {
	if !amountRe.MatchString(in.Amount) {
		return 0, fmt.Errorf("%w: amount", ErrInvalidIntent)
	}
	whole, frac, _ := strings.Cut(in.Amount, ".")
	var v int64
	for _, c := range whole + frac {
		v = v*10 + int64(c-'0')
	}
	return v, nil
}
