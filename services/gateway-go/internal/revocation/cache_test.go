package revocation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/epachayan/agentic-mandate/libs/go/revocationlist"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The same rules as the bank's RevocationCacheTests (CX-1 review findings).

var now = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

const iss = "https://trust-authority.mandate.internal"

type lists struct {
	key   *ecdsa.PrivateKey
	cache *Cache
}

func newLists(t *testing.T, client *http.Client, listURL string) *lists {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if client == nil {
		client = http.DefaultClient
	}
	l := &lists{key: k, cache: New(client, listURL, listURL+"/jwks", "", iss)}
	l.cache.Now = func() time.Time { return now }
	if err := l.cache.SetKeys([]byte(l.jwks())); err != nil {
		t.Fatal(err)
	}
	return l
}

func (l *lists) jwks() string {
	raw, _ := l.key.PublicKey.Bytes() // uncompressed point 04 || X || Y
	b64 := base64.RawURLEncoding.EncodeToString
	j, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": "t1", "x": b64(raw[1:33]), "y": b64(raw[33:])}}})
	return string(j)
}

func (l *lists) sign(number int64, issuedAt time.Time, serials []string, issuer string) string {
	if serials == nil {
		serials = []string{}
	}
	p, _ := json.Marshal(map[string]any{"iss": issuer, "number": number, "issued_at": issuedAt.Unix(), "serials": serials})
	return l.signRaw(string(p), "")
}

func (l *lists) signRaw(payload, header string) string {
	if header == "" {
		header = `{"alg":"ES256","typ":"` + revocationlist.TokenType + `","kid":"t1"}`
	}
	b64 := base64.RawURLEncoding.EncodeToString
	in := b64([]byte(header)) + "." + b64([]byte(payload))
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, l.key, d[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64(sig)
}

func TestFutureOrForeignListsAreNotInstalled(t *testing.T) { // CXR-05
	l := newLists(t, nil, "https://trust.test/v1/revocations")
	if err := l.cache.Accept(l.sign(1, now.Add(-5*time.Second), nil, iss)); err != nil {
		t.Fatalf("fresh list: %v", err)
	}
	if err := l.cache.Accept(l.sign(2, now.Add(7*24*time.Hour), nil, iss)); err == nil || !strings.Contains(err.Error(), "future") {
		t.Fatalf("list from the future: %v", err)
	}
	if err := l.cache.Accept(l.sign(3, now, nil, "https://wrong.example")); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("wrong issuer: %v", err)
	}
	if l.cache.Number() != 1 || !l.cache.Snapshot().IssuedAt.Equal(now.Add(-5*time.Second)) {
		t.Fatal("state changed by a refused list")
	}
	if err := l.cache.Accept(l.sign(4, now.Add(30*time.Second), nil, iss)); err != nil {
		t.Fatalf("within the 30 s leeway: %v", err)
	}
	if err := l.cache.Accept(l.sign(2, now, nil, iss)); !errors.Is(err, ErrOlder) {
		t.Fatalf("a lower number must be ignored: %v", err)
	}
}

// script serves queued bodies for the JWKS and the list; the last one repeats.
type script struct {
	mu         sync.Mutex
	jwks, list []string
	status     int
}

func (s *script) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := &s.list
	if strings.HasSuffix(r.URL.Path, "/jwks") {
		q = &s.jwks
	}
	if s.status != 0 && q == &s.list {
		w.WriteHeader(s.status)
		return
	}
	body := (*q)[0]
	if len(*q) > 1 {
		*q = (*q)[1:]
	}
	w.Header().Set("ETag", `"e1"`)
	_, _ = w.Write([]byte(body))
}

func (s *script) set(jwks, list string, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jwks, s.list, s.status = []string{jwks}, []string{list}, status
}

func TestMalformedRemoteDataNeverEscapesAndTheCacheRecovers(t *testing.T) { // CXR-10
	sc := &script{jwks: []string{"{}"}, list: []string{"e30.e30.AA"}}
	srv := httptest.NewServer(sc)
	defer srv.Close()
	l := newLists(t, srv.Client(), srv.URL+"/v1/revocations")
	l.cache.JWKSURL = srv.URL + "/jwks"
	for _, bad := range []string{"e30.e30.AA", l.signRaw("{}", ""), l.signRaw(`{"iss":1,"number":"x","issued_at":[],"serials":{}}`, ""),
		l.signRaw(`{"number":1,"issued_at":99999999999999,"serials":[]}`, ""), "not a jws",
		l.signRaw(`{"iss":"`+iss+`","number":1,"issued_at":1,"serials":[]}`, `{"alg":"none","typ":"`+revocationlist.TokenType+`","kid":"t1"}`)} {
		if err := l.cache.Accept(bad); err == nil {
			t.Fatalf("malformed list accepted: %s", bad)
		}
	}
	for _, bad := range []string{"{}", `{"keys":[{"kty":"EC","crv":"P-256","kid":"k","x":"AA","y":"AA"}]}`, "[]"} {
		sc.set(bad, "e30.e30.AA", 0)
		l.cache.keys = nil
		l.cache.Refresh(context.Background()) // must not panic; state kept
	}
	for _, ev := range []string{"{}", `{"type":"io.mandate.trust.revoked.v1","data":{"serials":[1],"list_number":1.5}}`, "[",
		`{"type":"io.mandate.trust.revoked.v1","data":{"serials":["x"]}}`} {
		l.cache.OnEvent([]byte(ev))
	}
	if len(l.cache.Snapshot().Serials) != 0 {
		t.Fatal("a malformed event added serials")
	}
	sc.set(l.jwks(), l.sign(5, now.Add(-2*time.Second), []string{"abc"}, iss), 0)
	l.cache.Refresh(context.Background())
	if l.cache.Number() != 5 || !l.cache.Snapshot().Serials["abc"] {
		t.Fatalf("did not recover with good data: number %d", l.cache.Number())
	}
}

func TestNotModifiedNeverRefreshesFreshness(t *testing.T) {
	sc := &script{}
	srv := httptest.NewServer(sc)
	defer srv.Close()
	l := newLists(t, srv.Client(), srv.URL+"/v1/revocations")
	sc.set(l.jwks(), l.sign(1, now.Add(-20*time.Second), nil, iss), 0)
	l.cache.Refresh(context.Background())
	if l.cache.Number() != 1 {
		t.Fatal("first list not installed")
	}
	sc.set(l.jwks(), "", http.StatusNotModified)
	l.cache.Refresh(context.Background())
	if !l.cache.Snapshot().IssuedAt.Equal(now.Add(-20 * time.Second)) {
		t.Fatal("a 304 moved freshness")
	}
	sc.set(l.jwks(), "", http.StatusInternalServerError)
	l.cache.Refresh(context.Background())
	if l.cache.Number() != 1 {
		t.Fatal("a failed refresh dropped the list")
	}
}

func TestEventWatermarkNeverMovesBackwards(t *testing.T) { // CXR-04
	l := newLists(t, nil, "https://trust.test/v1/revocations")
	must(t, l.cache.Accept(l.sign(1, now.Add(-5*time.Second), nil, iss)))
	l.cache.AddFromEvent([]string{"abc"}, 3)
	l.cache.AddFromEvent([]string{"abc"}, 2) // reordered or duplicated delivery
	must(t, l.cache.Accept(l.sign(2, now.Add(-time.Second), nil, iss)))
	if !l.cache.Snapshot().Serials["abc"] {
		t.Fatal("abc must stay until a list numbered 3 or more")
	}
	must(t, l.cache.Accept(l.sign(3, now, []string{"abc"}, iss)))
	if !l.cache.Snapshot().Serials["abc"] {
		t.Fatal("list 3 carries abc")
	}
}

func TestSameNumberListNeverDropsASerial(t *testing.T) { // CXR-14
	l := newLists(t, nil, "https://trust.test/v1/revocations")
	must(t, l.cache.Accept(l.sign(7, now.Add(-10*time.Second), []string{"abc"}, iss)))
	must(t, l.cache.Accept(l.sign(7, now.Add(-5*time.Second), nil, iss)))
	s := l.cache.Snapshot()
	if !s.Serials["abc"] || !s.IssuedAt.Equal(now.Add(-5*time.Second)) {
		t.Fatal("same number must keep abc and move freshness")
	}
	must(t, l.cache.Accept(l.sign(8, now, []string{"def"}, iss)))
	s = l.cache.Snapshot()
	if s.Serials["abc"] || !s.Serials["def"] {
		t.Fatal("a higher number replaces the set")
	}
}

func TestEventsAddImmediatelyUntilAListCoversThem(t *testing.T) {
	l := newLists(t, nil, "https://trust.test/v1/revocations")
	must(t, l.cache.Accept(l.sign(1, now, nil, iss)))
	l.cache.OnEvent([]byte(`{"type":"io.mandate.trust.revoked.v1","data":{"serials":["s1","s2"],"list_number":2}}`))
	l.cache.OnEvent([]byte(`{"type":"io.mandate.other.v1","data":{"serials":["s3"],"list_number":2}}`))
	s := l.cache.Snapshot()
	if !s.Serials["s1"] || !s.Serials["s2"] || s.Serials["s3"] {
		t.Fatalf("event serials: %v", s.Serials)
	}
	must(t, l.cache.Accept(l.sign(2, now, []string{"s1"}, iss)))
	if s := l.cache.Snapshot(); !s.Serials["s1"] || s.Serials["s2"] {
		t.Fatalf("list 2 speaks for the event: %v", s.Serials)
	}
}

func TestJWKSFileIsPreferred(t *testing.T) { // F15
	l := newLists(t, nil, "https://unreachable.invalid/v1/revocations")
	f := t.TempDir() + "/jwks.json"
	if err := os.WriteFile(f, []byte(l.jwks()), 0o600); err != nil {
		t.Fatal(err)
	}
	l.cache.JWKSFile = f
	l.cache.keys = nil
	if err := l.cache.LoadKeys(context.Background()); err != nil {
		t.Fatalf("keys from file: %v", err)
	}
	must(t, l.cache.Accept(l.sign(1, now, nil, iss)))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
