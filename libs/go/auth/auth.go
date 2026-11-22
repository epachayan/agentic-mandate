// Package auth validates OAuth 2.1 access tokens issued by the realm (RFC 9068 JWT profile) and
// exposes the caller as a Principal. The checks and their order follow contracts/tokens.md §1.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Principal is the authenticated caller of an internal endpoint.
type Principal struct {
	Subject       string
	ClientID      string // azp
	Scopes        []string
	Phone         string // E.164 without '+', as WhatsApp wa_id
	PhoneVerified bool
	Email         string
	EmailVerified bool
	TokenID       string
}

// HasScope reports whether the token carries scope s.
func (p Principal) HasScope(s string) bool { return slices.Contains(p.Scopes, s) }

type ctxKey struct{}

// WithPrincipal stores p on the context.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext returns the principal set by the middleware.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// Config of a resource server.
type Config struct {
	Issuer        string
	Audience      string
	JWKSURL       string
	AllowedAgents []string // azp allow-list
	Leeway        time.Duration
	HTTPClient    *http.Client
}

// Errors returned by Authenticate: ErrUnauthenticated (no or invalid token, 401) and ErrForbidden
// (a valid token that may not make this call, 403).
var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
)

var allowedAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256}

// Validator checks bearer tokens. It caches the issuer's JWKS and refetches on an unknown kid,
// at most once per refetchInterval, so a key rotation is picked up without a restart and a flood
// of forged kids cannot be turned into a flood of JWKS requests.
type Validator struct {
	cfg             Config
	mu              sync.RWMutex
	set             jose.JSONWebKeySet
	fetchedAt       time.Time
	lastMissRefetch time.Time
	refetchInterval time.Duration
	maxAge          time.Duration
	now             func() time.Time
}

// NewValidator builds a validator; the first JWKS fetch happens lazily.
func NewValidator(cfg Config) *Validator {
	if cfg.Leeway == 0 {
		cfg.Leeway = 30 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &Validator{cfg: cfg, refetchInterval: 30 * time.Second, maxAge: 10 * time.Minute, now: time.Now}
}

type claims struct {
	jwt.Claims
	Scope         string `json:"scope"`
	AuthorizedBy  string `json:"azp"`
	Phone         string `json:"phone_number"`
	PhoneVerified bool   `json:"phone_number_verified"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

// Validate parses and checks a compact JWT access token.
func (v *Validator) Validate(ctx context.Context, raw string) (Principal, error) {
	tok, err := jwt.ParseSigned(raw, allowedAlgs)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: malformed token", ErrUnauthenticated)
	}
	if len(tok.Headers) != 1 {
		return Principal{}, fmt.Errorf("%w: unexpected JWS structure", ErrUnauthenticated)
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != "" && !strings.EqualFold(typ, "JWT") && !strings.EqualFold(typ, "at+jwt") {
		return Principal{}, fmt.Errorf("%w: wrong token type %q", ErrUnauthenticated, typ)
	}
	key, err := v.key(ctx, h.KeyID)
	if err != nil {
		return Principal{}, err
	}
	var c claims
	if err := tok.Claims(key.Key, &c); err != nil {
		return Principal{}, fmt.Errorf("%w: bad signature", ErrUnauthenticated)
	}
	if err := c.ValidateWithLeeway(jwt.Expected{
		Issuer:      v.cfg.Issuer,
		AnyAudience: jwt.Audience{v.cfg.Audience},
		Time:        v.now(),
	}, v.cfg.Leeway); err != nil {
		return Principal{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}
	if c.Expiry == nil {
		return Principal{}, fmt.Errorf("%w: token has no exp", ErrUnauthenticated)
	}
	if c.Subject == "" {
		return Principal{}, fmt.Errorf("%w: token has no sub", ErrUnauthenticated)
	}
	if len(v.cfg.AllowedAgents) > 0 && !slices.Contains(v.cfg.AllowedAgents, c.AuthorizedBy) {
		return Principal{}, fmt.Errorf("%w: client %q is not an allowed agent", ErrForbidden, c.AuthorizedBy)
	}
	return Principal{
		Subject: c.Subject, ClientID: c.AuthorizedBy, Scopes: strings.Fields(c.Scope),
		Phone: strings.TrimPrefix(c.Phone, "+"), PhoneVerified: c.PhoneVerified,
		Email: c.Email, EmailVerified: c.EmailVerified, TokenID: c.ID,
	}, nil
}

func (v *Validator) key(ctx context.Context, kid string) (jose.JSONWebKey, error) {
	v.mu.RLock()
	stale := v.now().Sub(v.fetchedAt) > v.maxAge
	keys := v.set.Key(kid)
	v.mu.RUnlock()
	if len(keys) == 1 && !stale {
		return keys[0], nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	// Re-check under the write lock; another goroutine may have refreshed.
	if keys := v.set.Key(kid); len(keys) == 1 && v.now().Sub(v.fetchedAt) <= v.maxAge {
		return keys[0], nil
	}
	missRefetchAllowed := v.now().Sub(v.lastMissRefetch) >= v.refetchInterval
	if stale || missRefetchAllowed {
		if len(v.set.Key(kid)) == 0 {
			v.lastMissRefetch = v.now()
		}
		if err := v.fetchLocked(ctx); err != nil {
			slog.WarnContext(ctx, "jwks refresh failed", "err", err)
			if len(v.set.Keys) == 0 {
				return jose.JSONWebKey{}, fmt.Errorf("%w: issuer keys unavailable", ErrUnauthenticated)
			}
		}
	}
	keys = v.set.Key(kid)
	if len(keys) != 1 {
		return jose.JSONWebKey{}, fmt.Errorf("%w: unknown signing key", ErrUnauthenticated)
	}
	if !keys[0].Valid() || !keys[0].IsPublic() {
		return jose.JSONWebKey{}, fmt.Errorf("%w: unusable signing key", ErrUnauthenticated)
	}
	return keys[0], nil
}

func (v *Validator) fetchLocked(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks: HTTP %d", resp.StatusCode)
	}
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return fmt.Errorf("jwks: %w", err)
	}
	v.set, v.fetchedAt = set, v.now()
	return nil
}

// Middleware authenticates the request and requires scope. On failure it writes a problem
// response with a WWW-Authenticate header (RFC 6750 §3).
func (v *Validator) Middleware(scope string, onError func(http.ResponseWriter, *http.Request, int, string, string)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authz := r.Header.Get("Authorization")
			raw, ok := strings.CutPrefix(authz, "Bearer ")
			if !ok || raw == "" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="mandate"`)
				onError(w, r, http.StatusUnauthorized, "unauthenticated", "missing bearer token")
				return
			}
			p, err := v.Validate(r.Context(), strings.TrimSpace(raw))
			switch {
			case errors.Is(err, ErrForbidden):
				onError(w, r, http.StatusForbidden, "forbidden", err.Error())
				return
			case err != nil:
				w.Header().Set("WWW-Authenticate", `Bearer realm="mandate", error="invalid_token"`)
				onError(w, r, http.StatusUnauthorized, "invalid_token", err.Error())
				return
			}
			if scope != "" && !p.HasScope(scope) {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="mandate", error="insufficient_scope", scope=%q`, scope))
				onError(w, r, http.StatusForbidden, "insufficient_scope", "token lacks scope "+scope)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
		})
	}
}
