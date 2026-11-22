package httpapi

import (
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/epachayan/agentic-mandate/gateway/internal/mail"
	"github.com/epachayan/agentic-mandate/gateway/internal/model"
	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/problem"
)

// searchMail handles GET /v1/mail/messages?q=&max=: the user's matching Gmail messages.
func (s *Server) searchMail(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	limit, _ := strconv.Atoi(r.URL.Query().Get("max"))
	hits, err := s.Gmail.Search(r.Context(), principal.Subject, r.URL.Query().Get("q"), limit)
	if writeMailError(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": hits})
}

// getMail handles GET /v1/mail/messages/{id}: one message, its text and attachments.
func (s *Server) getMail(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	msg, err := s.Gmail.Get(r.Context(), principal.Subject, r.PathValue("id"))
	if writeMailError(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, msg)
}

// writeMailError writes the problem for a mail error and reports whether there was one.
func writeMailError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, mail.ErrNotConnected):
		problem.Write(w, r, http.StatusConflict, "mail_not_connected", "connect Gmail first: POST /v1/connections/google")
	case errors.Is(err, model.ErrNotFound):
		problem.Write(w, r, http.StatusNotFound, "not_found", "message not found")
	case errors.Is(err, mail.ErrUpstream):
		problem.Write(w, r, http.StatusBadGateway, "upstream", err.Error())
	default:
		problem.Write(w, r, http.StatusBadRequest, "invalid_request", err.Error())
	}
	return true
}

// connectGoogle handles POST /v1/connections/google: the URL the user opens to grant Gmail access.
func (s *Server) connectGoogle(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	u, err := s.Gmail.StartConnect(r.Context(), principal.Subject)
	if err != nil {
		problem.Write(w, r, http.StatusInternalServerError, "internal", "could not start connection")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"authorize_url": u})
}

var callbackPage = template.Must(template.New("cb").Parse(`<!doctype html><meta charset="utf-8"><title>Mandate</title>
<body style="font-family:system-ui;max-width:32rem;margin:4rem auto"><h1>{{.Title}}</h1><p>{{.Body}}</p></body>`))

// googleCallback handles GET /oauth/google/callback on the public listener: it finishes the
// authorisation-code flow and shows the user a short page.
func (s *Server) googleCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = callbackPage.Execute(w, map[string]string{"Title": "Not connected", "Body": "Google did not grant access (" + e + ")."})
		return
	}
	if _, err := s.Gmail.FinishConnect(r.Context(), q.Get("state"), q.Get("code")); err != nil {
		slog.WarnContext(r.Context(), "google connect failed", "err", err)
		w.WriteHeader(http.StatusBadRequest)
		_ = callbackPage.Execute(w, map[string]string{"Title": "Not connected", "Body": "This link has expired or was already used. Ask on WhatsApp for a new one."})
		return
	}
	_ = callbackPage.Execute(w, map[string]string{"Title": "Gmail connected", "Body": "You can close this page and go back to WhatsApp."})
}
