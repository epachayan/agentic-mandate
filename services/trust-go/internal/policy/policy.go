// Package policy decides whether a certificate may be issued (contracts/delegation.md section 7).
// Limits come only from configuration and from the verified parent certificate; a request can ask
// for less, never for more.
package policy

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/delegation"
)

// Refusal names (contracts section 7). One list, used verbatim by tests and vectors.
const (
	ScopeWidening          = "scope_widening"
	TTLExceedsParent       = "ttl_exceeds_parent"
	CeilingExceedsParent   = "ceiling_exceeds_parent"
	CurrencyMismatchParent = "currency_mismatch_parent"
	ScopeNotAllowed        = "scope_not_allowed"
	TTLExceedsCap          = "ttl_exceeds_cap"
	CeilingExceedsCap      = "ceiling_exceeds_cap"
	CurrencyNotAllowed     = "currency_not_allowed"
	ParentInvalid          = "parent_invalid"
	PrincipalBlocked       = "principal_blocked"
	RenewNotPermitted      = "renew_not_permitted"
	RevokeNotPermitted     = "revoke_not_permitted"
	InvalidRequest         = "invalid_request"
	RateLimited            = "rate_limited"
)

// Refusal is a typed denial with its HTTP status.
type Refusal struct {
	Type   string
	Status int
	Detail string
}

func (r *Refusal) Error() string { return r.Type + ": " + r.Detail }

func refuse(typ, format string, args ...any) *Refusal {
	status := http.StatusUnprocessableEntity
	switch typ {
	case InvalidRequest:
		status = http.StatusBadRequest
	case PrincipalBlocked, RenewNotPermitted, RevokeNotPermitted:
		status = http.StatusForbidden
	case RateLimited:
		status = http.StatusTooManyRequests
	}
	return &Refusal{Type: typ, Status: status, Detail: fmt.Sprintf(format, args...)}
}

// Config holds every cap. Nothing in a request can raise it.
type Config struct {
	WorkloadScopes map[string][]string // SPIFFE ID -> scopes it may hold
	RunTTL         time.Duration       // default run TTL
	RunTTLMax      time.Duration
	PaymentTTL     time.Duration
	PaymentTTLMax  time.Duration
	Currencies     []string         // allowed currencies
	AmountCaps     map[string]int64 // currency -> maximum ceiling in minor units
}

// Default returns the contract defaults (section 2) with no workloads and INR only.
func Default() Config {
	return Config{RunTTL: 30 * time.Minute, RunTTLMax: time.Hour, PaymentTTL: 10 * time.Minute, PaymentTTLMax: 15 * time.Minute,
		Currencies: []string{"INR"}, AmountCaps: map[string]int64{"INR": 50_000_000}, WorkloadScopes: map[string][]string{}}
}

// RunRequest asks for a run agent certificate.
type RunRequest struct {
	RunID          string
	Scopes         []string
	TTL            time.Duration // zero: default
	Currency       string
	MaxAmountMinor int64
}

// PaymentRequest asks for a payment sub-agent certificate under a verified parent.
type PaymentRequest struct {
	Scopes         []string
	PayeeID        string
	Currency       string
	MaxAmountMinor int64
	TTL            time.Duration
}

// Decision is what to put in the certificate.
type Decision struct {
	Claims   delegation.Claims
	NotAfter time.Time
}

var (
	runIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	payeeRe = regexp.MustCompile(`^[\x21-\x7e]{1,128}$`)
)

// Run decides a run certificate for workload acting for sub.
func (c Config) Run(workload, sub string, r RunRequest, now time.Time) (Decision, *Refusal) {
	if !runIDRe.MatchString(r.RunID) {
		return Decision{}, refuse(InvalidRequest, "run_id")
	}
	if ref := c.shapeScopes(r.Scopes); ref != nil {
		return Decision{}, ref
	}
	if ref := c.allowed(workload, r.Scopes); ref != nil {
		return Decision{}, ref
	}
	money := slices.Contains(r.Scopes, delegation.ScopePayments)
	if money != (r.Currency != "" || r.MaxAmountMinor != 0) {
		return Decision{}, refuse(InvalidRequest, "currency and max_amount_minor are required exactly when payments:initiate is requested")
	}
	if money {
		if ref := c.money(r.Currency, r.MaxAmountMinor); ref != nil {
			return Decision{}, ref
		}
	}
	ttl, ref := ttlWithin(r.TTL, c.RunTTL, c.RunTTLMax)
	if ref != nil {
		return Decision{}, ref
	}
	return Decision{
		Claims: delegation.Claims{V: 1, Kind: delegation.KindRun, Sub: sub, Workload: workload, RunID: r.RunID, Scopes: r.Scopes,
			Currency: r.Currency, MaxAmountMinor: r.MaxAmountMinor},
		NotAfter: now.Add(ttl),
	}, nil
}

// Payment decides a payment certificate under parent (already verified by the caller).
func (c Config) Payment(workload, sub string, parent delegation.Claims, parentSerial string, parentNotAfter time.Time,
	r PaymentRequest, now time.Time) (Decision, *Refusal) {
	if len(r.Scopes) != 1 || r.Scopes[0] != delegation.ScopePayments {
		return Decision{}, refuse(InvalidRequest, `payment certificates carry exactly ["payments:initiate"]`)
	}
	if !payeeRe.MatchString(r.PayeeID) {
		return Decision{}, refuse(InvalidRequest, "payee_id")
	}
	if parent.Kind != delegation.KindRun || parent.Workload != workload || parent.Sub != sub {
		return Decision{}, refuse(ParentInvalid, "parent is not a run certificate of this workload and user")
	}
	if ref := c.allowed(workload, r.Scopes); ref != nil {
		return Decision{}, ref
	}
	if ref := c.money(r.Currency, r.MaxAmountMinor); ref != nil {
		return Decision{}, ref
	}
	ttl, ref := ttlWithin(r.TTL, c.PaymentTTL, c.PaymentTTLMax)
	if ref != nil {
		return Decision{}, ref
	}
	notAfter := now.Add(ttl)
	// Narrowing against the parent, in the verifier's R8 order.
	for _, s := range r.Scopes {
		if !parent.HasScope(s) {
			return Decision{}, refuse(ScopeWidening, "parent lacks %s", s)
		}
	}
	if notAfter.After(parentNotAfter) {
		return Decision{}, refuse(TTLExceedsParent, "requested expiry is after the parent's")
	}
	if r.MaxAmountMinor > parent.MaxAmountMinor {
		return Decision{}, refuse(CeilingExceedsParent, "ceiling %d above the parent's %d", r.MaxAmountMinor, parent.MaxAmountMinor)
	}
	if r.Currency != parent.Currency {
		return Decision{}, refuse(CurrencyMismatchParent, "currency %s differs from the parent's %s", r.Currency, parent.Currency)
	}
	return Decision{
		Claims: delegation.Claims{V: 1, Kind: delegation.KindPayment, Sub: sub, Workload: workload, RunID: parent.RunID, Scopes: r.Scopes,
			Currency: r.Currency, MaxAmountMinor: r.MaxAmountMinor, PayeeID: r.PayeeID, ParentSerial: parentSerial},
		NotAfter: notAfter,
	}, nil
}

func (c Config) shapeScopes(scopes []string) *Refusal {
	if len(scopes) == 0 || !sort.StringsAreSorted(scopes) || len(slices.Compact(slices.Clone(scopes))) != len(scopes) {
		return refuse(InvalidRequest, "scopes must be a non-empty, sorted list without duplicates")
	}
	for _, s := range scopes {
		if !slices.Contains(delegation.Scopes, s) {
			return refuse(InvalidRequest, "unknown scope %q", s)
		}
	}
	return nil
}

func (c Config) allowed(workload string, scopes []string) *Refusal {
	allow := c.WorkloadScopes[workload]
	for _, s := range scopes {
		if !slices.Contains(allow, s) {
			return refuse(ScopeNotAllowed, "%s may not hold %s", workload, s)
		}
	}
	return nil
}

func (c Config) money(currency string, ceiling int64) *Refusal {
	if !slices.Contains(c.Currencies, currency) {
		return refuse(CurrencyNotAllowed, "currency %q", currency)
	}
	limit, ok := c.AmountCaps[currency]
	if ceiling < 1 {
		return refuse(InvalidRequest, "max_amount_minor must be positive")
	}
	if !ok || ceiling > limit {
		return refuse(CeilingExceedsCap, "ceiling %d above the cap for %s", ceiling, currency)
	}
	return nil
}

func ttlWithin(asked, def, max time.Duration) (time.Duration, *Refusal) {
	switch {
	case asked < 0:
		return 0, refuse(InvalidRequest, "ttl_seconds must be positive")
	case asked == 0:
		asked = def
	}
	if asked > max {
		return 0, refuse(TTLExceedsCap, "ttl %s above the cap %s", asked, max)
	}
	return asked, nil
}

// RefuseBlocked reports a block refusal.
func RefuseBlocked(what string) *Refusal {
	return refuse(PrincipalBlocked, "%s is blocked by an operator revocation", what)
}

// RefuseRenewal refuses a renewal.
func RefuseRenewal(detail string) *Refusal { return refuse(RenewNotPermitted, "%s", detail) }

// RefuseRevocation refuses a revocation.
func RefuseRevocation(detail string) *Refusal { return refuse(RevokeNotPermitted, "%s", detail) }

// RefuseInvalid refuses a malformed request.
func RefuseInvalid(detail string) *Refusal { return refuse(InvalidRequest, "%s", detail) }

// RefuseRateLimited refuses a caller over its certificate request rate.
func RefuseRateLimited() *Refusal { return refuse(RateLimited, "too many certificate requests") }

// RefuseParent refuses a parent that fails verification.
func RefuseParent(detail string) *Refusal { return refuse(ParentInvalid, "%s", detail) }
