package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type issuer struct {
	key     *rsa.PrivateKey
	kid     string
	server  *httptest.Server
	fetches atomic.Int32
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	is := &issuer{key: k, kid: "kid-1"}
	is.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		is.fetches.Add(1)
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &is.key.PublicKey, KeyID: is.kid, Algorithm: "RS256", Use: "sig"}}})
	}))
	t.Cleanup(is.server.Close)
	return is
}

func (is *issuer) sign(t *testing.T, mutate func(map[string]any), headerKid string) string {
	t.Helper()
	now := time.Now()
	c := map[string]any{
		"iss": "https://kc/realms/mandate", "aud": []string{"gateway", "account"}, "sub": "user-1",
		"azp": "mandate-agent", "scope": "openid mail:read", "exp": now.Add(5 * time.Minute).Unix(),
		"iat": now.Unix(), "jti": "t1", "phone_number": "+919800000001", "phone_number_verified": true,
	}
	if mutate != nil {
		mutate(c)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: is.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", headerKid))
	if err != nil {
		t.Fatal(err)
	}
	s, err := jwt.Signed(signer).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validator(is *issuer) *Validator {
	return NewValidator(Config{Issuer: "https://kc/realms/mandate", Audience: "gateway", JWKSURL: is.server.URL, AllowedAgents: []string{"mandate-agent"}})
}

func TestValidTokenYieldsPrincipal(t *testing.T) {
	is := newIssuer(t)
	p, err := validator(is).Validate(context.Background(), is.sign(t, nil, is.kid))
	if err != nil {
		t.Fatal(err)
	}
	if p.Subject != "user-1" || p.Phone != "919800000001" || !p.PhoneVerified || !p.HasScope("mail:read") || p.ClientID != "mandate-agent" {
		t.Fatalf("principal %+v", p)
	}
}

func TestRejections(t *testing.T) {
	is := newIssuer(t)
	cases := map[string]struct {
		mutate func(map[string]any)
		want   error
	}{
		"wrong audience": {func(c map[string]any) { c["aud"] = "bank-agent" }, ErrUnauthenticated},
		"wrong issuer":   {func(c map[string]any) { c["iss"] = "https://evil" }, ErrUnauthenticated},
		"expired":        {func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, ErrUnauthenticated},
		"no exp":         {func(c map[string]any) { delete(c, "exp") }, ErrUnauthenticated},
		"no sub":         {func(c map[string]any) { delete(c, "sub") }, ErrUnauthenticated},
		"not an agent":   {func(c map[string]any) { c["azp"] = "random-spa" }, ErrForbidden},
		"future nbf":     {func(c map[string]any) { c["nbf"] = time.Now().Add(time.Hour).Unix() }, ErrUnauthenticated},
	}
	v := validator(is)
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := v.Validate(context.Background(), is.sign(t, tc.mutate, is.kid))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
}

func TestRejectsTokenFromAnotherKey(t *testing.T) {
	is := newIssuer(t)
	other := newIssuer(t)
	tok := other.sign(t, nil, is.kid) // claims a kid the issuer publishes, signed by someone else
	if _, err := validator(is).Validate(context.Background(), tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("forged token accepted: %v", err)
	}
}

func TestRejectsAlgNoneAndHS256(t *testing.T) {
	is := newIssuer(t)
	hs, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")}, (&jose.SignerOptions{}).WithHeader("kid", is.kid))
	tok, _ := jwt.Signed(hs).Claims(map[string]any{"iss": "https://kc/realms/mandate", "aud": "gateway", "sub": "x", "exp": time.Now().Add(time.Minute).Unix(), "azp": "mandate-agent"}).Serialize()
	if _, err := validator(is).Validate(context.Background(), tok); err == nil {
		t.Fatal("HS256 token accepted")
	}
	none := "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."
	if _, err := validator(is).Validate(context.Background(), none); err == nil {
		t.Fatal("alg=none accepted")
	}
}

func TestUnknownKidRefetchIsRateLimited(t *testing.T) {
	is := newIssuer(t)
	v := validator(is)
	if _, err := v.Validate(context.Background(), is.sign(t, nil, is.kid)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		_, _ = v.Validate(context.Background(), is.sign(t, nil, "unknown-kid"))
	}
	if n := is.fetches.Load(); n > 2 {
		t.Fatalf("unknown kids caused %d JWKS fetches", n)
	}
}

func TestKeyRotationPickedUpOnUnknownKid(t *testing.T) {
	is := newIssuer(t)
	v := validator(is)
	v.refetchInterval = 0
	if _, err := v.Validate(context.Background(), is.sign(t, nil, is.kid)); err != nil {
		t.Fatal(err)
	}
	is.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	is.kid = "kid-2"
	if _, err := v.Validate(context.Background(), is.sign(t, nil, "kid-2")); err != nil {
		t.Fatalf("rotated key not picked up: %v", err)
	}
}

func TestMiddlewareScopes(t *testing.T) {
	is := newIssuer(t)
	v := validator(is)
	var status int
	onErr := func(w http.ResponseWriter, r *http.Request, code int, typ, detail string) {
		status = code
		w.WriteHeader(code)
	}
	h := v.Middleware("approvals:request", onErr)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { status = 200 }))
	req := httptest.NewRequest("POST", "/", nil)
	req.Header.Set("Authorization", "Bearer "+is.sign(t, nil, is.kid))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if status != http.StatusForbidden || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("missing scope: status %d", status)
	}
	req.Header.Set("Authorization", "Bearer "+is.sign(t, func(c map[string]any) { c["scope"] = "approvals:request" }, is.kid))
	h.ServeHTTP(httptest.NewRecorder(), req)
	if status != 200 {
		t.Fatalf("with scope: status %d", status)
	}
	req.Header.Del("Authorization")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if status != http.StatusUnauthorized {
		t.Fatalf("no token: status %d", status)
	}
}

func TestES256TokensAccepted(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "ec", Algorithm: "ES256", Use: "sig"}}})
	}))
	defer srv.Close()
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, (&jose.SignerOptions{}).WithHeader("kid", "ec"))
	tok, _ := jwt.Signed(signer).Claims(map[string]any{"iss": "i", "aud": "gateway", "sub": "s", "azp": "mandate-agent", "exp": time.Now().Add(time.Minute).Unix()}).Serialize()
	v := NewValidator(Config{Issuer: "i", Audience: "gateway", JWKSURL: srv.URL, AllowedAgents: []string{"mandate-agent"}})
	if _, err := v.Validate(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
}
