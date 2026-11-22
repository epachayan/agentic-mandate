// Package revocation keeps the trust authority's signed revocation list (contracts/delegation.md
// section 8), refreshed with ETags and topped up by io.mandate.trust.revoked.v1 events read from
// JetStream (section 10). It mirrors the bank agent's RevocationCache, including the CX-1 fixes:
// freshness only from a signed issued_at (never a 304), lists from the future or with the wrong
// iss refused, a list with the number already held can only add serials, event watermarks never
// move backwards, and malformed remote data never escapes (the previous state is kept).
package revocation

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/epachayan/agentic-mandate/libs/go/revocationlist"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/delegation"
)

// Cache holds the newest verified list plus serials from events not yet covered by a list.
type Cache struct {
	HTTP           *http.Client
	ListURL        string
	JWKSURL        string // used when JWKSFile is empty
	JWKSFile       string // DELEGATION_JWKS_FILE: keys from this file, never the network
	ExpectedIssuer string // the list's required iss; empty skips the check
	Now            func() time.Time

	mu         sync.Mutex
	listed     map[string]bool
	fromEvents map[string]int64
	number     int64
	issuedAt   time.Time
	etag       string
	keys       map[string]*ecdsa.PublicKey
}

// New returns an empty cache (no fresh list: verification fails closed until one is fetched).
func New(client *http.Client, listURL, jwksURL, jwksFile, issuer string) *Cache {
	return &Cache{HTTP: client, ListURL: listURL, JWKSURL: jwksURL, JWKSFile: jwksFile, ExpectedIssuer: issuer, Now: time.Now, number: -1}
}

func (c *Cache) now() time.Time {
	if c.Now == nil {
		return time.Now()
	}
	return c.Now()
}

// Snapshot is the revocation input of the verifier.
func (c *Cache) Snapshot() delegation.Revocation {
	c.mu.Lock()
	defer c.mu.Unlock()
	all := make(map[string]bool, len(c.listed)+len(c.fromEvents))
	for s := range c.listed {
		all[s] = true
	}
	for s := range c.fromEvents {
		all[s] = true
	}
	return delegation.Revocation{Serials: all, IssuedAt: c.issuedAt}
}

// Number is the number of the list held (-1 before the first).
func (c *Cache) Number() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.number
}

// Refresh fetches the list. Any failure keeps the previous state (the staleness bound then applies).
func (c *Cache) Refresh(ctx context.Context) {
	if err := c.refresh(ctx); err != nil && ctx.Err() == nil {
		slog.WarnContext(ctx, "revocation list refresh failed; keeping the previous list", "err", err)
	}
}

func (c *Cache) refresh(ctx context.Context) error {
	c.mu.Lock()
	noKeys, etag := len(c.keys) == 0, c.etag
	c.mu.Unlock()
	if noKeys {
		if err := c.LoadKeys(ctx); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.ListURL, nil)
	if err != nil {
		return err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified {
		return nil // freshness comes only from a signed issued_at, never from a 304
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("revocation list: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if err := c.Accept(string(body)); err != nil {
		if kerr := c.LoadKeys(ctx); kerr != nil { // key rotation: retry once with fresh keys
			return errors.Join(err, kerr)
		}
		if err := c.Accept(string(body)); err != nil {
			return fmt.Errorf("revocation list rejected: %w", err)
		}
	}
	c.mu.Lock()
	c.etag = resp.Header.Get("ETag")
	c.mu.Unlock()
	return nil
}

type listPayload struct {
	Iss      *string   `json:"iss"`
	Number   *int64    `json:"number"`
	IssuedAt *int64    `json:"issued_at"`
	Serials  *[]string `json:"serials"`
}

// ErrOlder reports a list older than the one held (not installed).
var ErrOlder = errors.New("older than the current list")

// Accept verifies and applies a list. A re-read of the list already held is not an error.
func (c *Cache) Accept(jws string) error {
	rawBody, err := c.verifyJWS(jws)
	if err != nil {
		return err
	}
	number, issuedAt, serials, err := c.parseList(rawBody)
	if err != nil {
		return err
	}
	return c.install(number, issuedAt, serials)
}

// verifyJWS checks the compact JWS header (ES256, the list typ, a known kid) and signature, and
// returns the payload bytes.
func (c *Cache) verifyJWS(jws string) ([]byte, error) {
	parts := strings.Split(strings.TrimSpace(jws), ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	rawHead, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	var head struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(rawHead, &head); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	if head.Alg != "ES256" || head.Typ != revocationlist.TokenType {
		return nil, errors.New("alg or typ")
	}
	c.mu.Lock()
	key := c.keys[head.Kid]
	c.mu.Unlock()
	if key == nil {
		return nil, errors.New("unknown kid")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("bad signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("bad signature")
	}
	rawBody, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	return rawBody, nil
}

// parseList validates a verified list payload: required fields, issued_at not in the future and
// the expected issuer.
func (c *Cache) parseList(rawBody []byte) (number int64, issuedAt time.Time, serials map[string]bool, err error) {
	var p listPayload
	if err := json.NewDecoder(bytes.NewReader(rawBody)).Decode(&p); err != nil {
		return 0, time.Time{}, nil, fmt.Errorf("payload: %w", err)
	}
	if p.Number == nil || p.IssuedAt == nil || p.Serials == nil {
		return 0, time.Time{}, nil, errors.New("payload: number, issued_at and serials are required")
	}
	issuedAt = time.Unix(*p.IssuedAt, 0)
	if issuedAt.Sub(c.now()) > revocationlist.FutureLeeway {
		return 0, time.Time{}, nil, errors.New("issued_at is in the future") // CXR-05: would stretch the staleness bound
	}
	if c.ExpectedIssuer != "" && (p.Iss == nil || *p.Iss != c.ExpectedIssuer) {
		return 0, time.Time{}, nil, errors.New("wrong issuer")
	}
	serials = make(map[string]bool, len(*p.Serials))
	for _, s := range *p.Serials {
		serials[s] = true
	}
	return *p.Number, issuedAt, serials, nil
}

// install replaces the held list with a newer one. An older number is ErrOlder; the same list
// re-read is a no-op; the same number with a later issued_at only refreshes freshness and can only
// add serials (CXR-14). Event-only revocations the new list covers are dropped.
func (c *Cache) install(number int64, issuedAt time.Time, serials map[string]bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if number < c.number || (number == c.number && !issuedAt.After(c.issuedAt)) {
		if number == c.number {
			return nil // the same list re-read
		}
		return ErrOlder
	}
	if number == c.number {
		for s := range c.listed {
			serials[s] = true
		}
	}
	c.number, c.issuedAt, c.listed = number, issuedAt, serials
	for s, n := range c.fromEvents {
		if n <= number {
			delete(c.fromEvents, s) // the signed list now speaks for these
		}
	}
	return nil
}

// AddFromEvent applies a trust.revoked.v1 event at once. Events can only add revocations.
func (c *Cache) AddFromEvent(serials []string, listNumber int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fromEvents == nil {
		c.fromEvents = map[string]int64{}
	}
	for _, s := range serials {
		if seen, ok := c.fromEvents[s]; !ok || listNumber > seen {
			c.fromEvents[s] = listNumber // CXR-04: keep the highest list number seen
		}
	}
}

// OnEvent handles a raw CloudEvent body. Anything unreadable is ignored as a whole.
func (c *Cache) OnEvent(body []byte) {
	var evt struct {
		Type string `json:"type"`
		Data *struct {
			Serials    *[]string `json:"serials"`
			ListNumber *int64    `json:"list_number"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &evt); err != nil {
		slog.Warn("unreadable trust.revoked event ignored", "err", err)
		return
	}
	if evt.Type != revocationlist.EventType {
		return
	}
	if evt.Data == nil || evt.Data.Serials == nil || evt.Data.ListNumber == nil {
		slog.Warn("trust.revoked event without serials or list_number ignored")
		return
	}
	c.AddFromEvent(*evt.Data.Serials, *evt.Data.ListNumber)
}

// SetKeys installs the list keys from a JWKS document (EC P-256 keys only).
func (c *Cache) SetKeys(jwks []byte) error {
	var doc struct {
		Keys []struct {
			Kty, Crv, Kid, X, Y string
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwks, &doc); err != nil {
		return fmt.Errorf("jwks: %w", err)
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" {
			continue
		}
		x, errX := base64.RawURLEncoding.DecodeString(k.X)
		y, errY := base64.RawURLEncoding.DecodeString(k.Y)
		if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
			continue
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			continue // not on the curve
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return errors.New("jwks: no P-256 keys")
	}
	c.mu.Lock()
	c.keys = keys
	c.mu.Unlock()
	return nil
}

// LoadKeys reads the list keys from JWKSFile, or else fetches JWKSURL.
func (c *Cache) LoadKeys(ctx context.Context) error {
	if c.JWKSFile != "" {
		b, err := os.ReadFile(c.JWKSFile)
		if err != nil {
			return err
		}
		return c.SetKeys(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return c.SetKeys(b)
}

// Run refreshes every interval until ctx ends.
func (c *Cache) Run(ctx context.Context, every time.Duration) {
	c.Refresh(ctx)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Refresh(ctx)
		}
	}
}
