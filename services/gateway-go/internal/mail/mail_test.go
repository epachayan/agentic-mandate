package mail

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/epachayan/agentic-mandate/gateway/internal/keys"
	"github.com/epachayan/agentic-mandate/gateway/internal/model"
	"github.com/epachayan/agentic-mandate/gateway/internal/store"
)

// fakeGoogle plays both the OAuth token endpoint and the Gmail API.
func fakeGoogle(t *testing.T) (*httptest.Server, *sync.Map) {
	seen := &sync.Map{}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		seen.Store("grant_"+r.Form.Get("grant_type"), r.Form.Encode())
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if r.Form.Get("code") != "good-code" || r.Form.Get("code_verifier") == "" {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"at-1","refresh_token":"rt-1","expires_in":3600,"token_type":"Bearer","scope":"` + ScopeGmailReadonly + `"}`))
		case "refresh_token":
			if r.Form.Get("refresh_token") == "revoked" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"at-2","expires_in":3600,"token_type":"Bearer"}`))
		}
	})
	body := base64.URLEncoding.EncodeToString([]byte("Your BESCOM bill for October is Rs. 1,450.00. Due 20 Nov."))
	htmlBody := base64.URLEncoding.EncodeToString([]byte("<p>Hello<br>Amount: <b>&#8377;1,450.00</b></p><script>x()</script>"))
	mux.HandleFunc("/gmail/v1/users/me/messages", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at-2" {
			w.WriteHeader(401)
			return
		}
		seen.Store("q", r.URL.Query().Get("q"))
		_, _ = w.Write([]byte(`{"messages":[{"id":"m1"},{"id":"m2"}]}`))
	})
	mux.HandleFunc("/gmail/v1/users/me/messages/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/gmail/v1/users/me/messages/")
		hdrs := `[{"name":"From","value":"=?utf-8?q?BESCOM_Billing?= <bills@bescom.example>"},{"name":"Subject","value":"October bill"}]`
		switch id {
		case "m1":
			_, _ = w.Write([]byte(`{"id":"m1","snippet":"Your BESCOM bill &amp; more","internalDate":"1762500000000","payload":{"mimeType":"multipart/alternative","headers":` + hdrs + `,"parts":[{"mimeType":"text/html","body":{"data":"` + htmlBody + `"}},{"mimeType":"text/plain","body":{"data":"` + body + `"}}]}}`))
		case "m2":
			_, _ = w.Write([]byte(`{"id":"m2","snippet":"","internalDate":"1762500000000","payload":{"mimeType":"text/html","headers":` + hdrs + `,"body":{"data":"` + htmlBody + `"}}}`))
		default:
			w.WriteHeader(404)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, seen
}

func newGmail(t *testing.T, srv *httptest.Server, st model.Store) *Gmail {
	kr, _ := keys.NewKeyring(map[string][]byte{"k1": bytes.Repeat([]byte{7}, 32)}, "k1")
	return &Gmail{
		OAuth: oauth2.Config{ClientID: "cid", ClientSecret: "sec", RedirectURL: "https://gw/oauth/google/callback",
			Scopes: []string{ScopeGmailReadonly}, Endpoint: oauth2.Endpoint{AuthURL: srv.URL + "/auth", TokenURL: srv.URL + "/token", AuthStyle: oauth2.AuthStyleInParams}},
		APIBase: srv.URL, Store: st, Keyring: kr, HTTP: srv.Client(), Now: time.Now,
	}
}

func TestConnectSearchAndRead(t *testing.T) {
	srv, seen := fakeGoogle(t)
	st := store.NewMemory()
	g := newGmail(t, srv, st)
	ctx := context.Background()

	if _, err := g.Search(ctx, "u1", "bill", 5); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("before connect: %v", err)
	}
	authURL, err := g.StartConnect(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("access_type") != "offline" || q.Get("state") == "" {
		t.Fatalf("auth url missing PKCE/offline: %s", authURL)
	}
	if _, err := g.FinishConnect(ctx, "forged-state", "good-code"); err == nil {
		t.Fatal("forged state accepted")
	}
	sub, err := g.FinishConnect(ctx, q.Get("state"), "good-code")
	if err != nil || sub != "u1" {
		t.Fatalf("finish: %v", err)
	}
	if _, err := g.FinishConnect(ctx, q.Get("state"), "good-code"); err == nil {
		t.Fatal("state reused")
	}
	cred, _ := st.GetGoogleCredential(ctx, "u1")
	if strings.Contains(cred.SealedRefresh, "rt-1") {
		t.Fatal("refresh token stored in clear")
	}

	hits, err := g.Search(ctx, "u1", "from:bescom newer_than:30d", 5)
	if err != nil || len(hits) != 2 {
		t.Fatalf("search: %v %d", err, len(hits))
	}
	if hits[0].From != "BESCOM Billing <bills@bescom.example>" || hits[0].Snippet != "Your BESCOM bill & more" || hits[0].ReceivedAt == "" {
		t.Fatalf("summary %+v", hits[0])
	}
	if v, _ := seen.Load("q"); v != "from:bescom newer_than:30d" {
		t.Fatalf("query forwarded as %v", v)
	}
	m1, err := g.Get(ctx, "u1", "m1")
	if err != nil || !strings.Contains(m1.Text, "Rs. 1,450.00") {
		t.Fatalf("plain preferred: %q %v", m1.Text, err)
	}
	m2, _ := g.Get(ctx, "u1", "m2")
	if strings.Contains(m2.Text, "<") || strings.Contains(m2.Text, "x()") || !strings.Contains(m2.Text, "₹1,450.00") {
		t.Fatalf("html stripped: %q", m2.Text)
	}
	if _, err := g.Get(ctx, "u1", "missing"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := g.Search(ctx, "u1", "bill\r\nX-Header: y", 5); err == nil {
		t.Fatal("control characters in query accepted")
	}
}

func TestRevokedGrantMeansNotConnected(t *testing.T) {
	srv, _ := fakeGoogle(t)
	st := store.NewMemory()
	g := newGmail(t, srv, st)
	sealed, _ := g.Keyring.Seal([]byte("revoked"), "u1")
	_ = st.PutGoogleCredential(context.Background(), model.GoogleCredential{Subject: "u1", SealedRefresh: sealed, KeyID: "k1"})
	if _, err := g.Search(context.Background(), "u1", "bill", 5); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("revoked: %v", err)
	}
}

// A minimal SMTP server that records one message.
func TestSMTPSend(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		w("220 test ESMTP")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					w("250 ok")
					got <- data.String()
					continue
				}
				data.WriteString(line)
				continue
			}
			switch cmd := strings.ToUpper(strings.Fields(line)[0]); cmd {
			case "EHLO", "HELO":
				w("250 test")
			case "DATA":
				inData = true
				w("354 go")
			case "QUIT":
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}()
	s := SMTP{Addr: ln.Addr().String(), From: "Mandate <no-reply@mandate.example>", AllowPlaintext: true}
	if err := s.Send(context.Background(), "nitin@example.com", "Payment settled ✓", "₹1,450.00 paid to BESCOM.", "notif-1"); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	if !strings.Contains(msg, "Message-ID: <") || !strings.Contains(msg, "=?utf-8?q?") || !strings.Contains(msg, "Auto-Submitted: auto-generated") {
		t.Fatalf("message headers:\n%s", msg)
	}
	strict := SMTP{Addr: ln.Addr().String(), From: "x@y.z", Timeout: time.Second}
	if err := strict.Send(context.Background(), "a@b.c", "s", "b", "k"); err == nil {
		t.Fatal("plaintext SMTP allowed without opt-in")
	}
}
