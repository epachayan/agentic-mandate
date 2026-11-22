package httpapi

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"

	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/problem"
	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/revoke"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

// revoke handles POST /v1/revocations: the kill switch (contracts/delegation.md section 8).
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	anyScope := principal.HasScope(ScopeRevokeAny)
	if !anyScope && !principal.HasScope(ScopeRevoke) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mandate", error="insufficient_scope", scope="delegations:revoke"`)
		problem.Write(w, r, http.StatusForbidden, "insufficient_scope", "token lacks scope delegations:revoke")
		return
	}
	call := s.beginMutation(w, r, mutation{action: audit.ActionRevoke})
	if call == nil {
		return
	}
	if anyScope && !slices.Contains(s.Operators, call.peer) {
		s.writeRefusal(w, r, audit.ActionRevoke, call, "", policy.RefuseRevocation("delegations:revoke_any is accepted only from an operator workload"))
		return
	}
	var in revoke.Request
	if err := decodeStrict(call.body, &in); err != nil {
		s.writeRefusal(w, r, audit.ActionRevoke, call, "", policy.RefuseInvalid(err.Error()))
		return
	}
	caller := revoke.Caller{Workload: call.peer, ClientID: principal.ClientID, Sub: principal.Subject, Any: anyScope}
	s.Revoker.ApplyDefaults(&in)
	if refusal := s.Revoker.Validate(caller, in); refusal != nil {
		s.writeRefusal(w, r, audit.ActionRevoke, call, "", refusal)
		return
	}
	serials, refusal, err := s.Revoker.Targets(r.Context(), caller, in)
	if err != nil {
		internalError(w, r, err)
		return
	}
	if refusal != nil {
		s.writeRefusal(w, r, audit.ActionRevoke, call, "", refusal)
		return
	}
	_, body, err := s.Revoker.Commit(r.Context(), caller, in, serials, call.peer, call.idempotencyKey, call.fingerprint)
	var replay *store.ReplayError
	switch {
	case errors.As(err, &replay): // an identical revocation with this key committed first (CXR-02)
		writeReplay(w, replay.Record.Body)
		return
	case errors.Is(err, store.ErrIdempotencyConflict):
		writeKeyReused(w, r)
		return
	case err != nil:
		internalError(w, r, err)
		return
	}
	slog.InfoContext(r.Context(), "revoked", "by", in.By, "count", len(serials), "workload", call.peer)
	writeMutationResult(w, http.StatusOK, body)
}

// revocationList handles GET /v1/revocations: the signed list, with an ETag for conditional reads.
func (s *Server) revocationList(w http.ResponseWriter, r *http.Request) {
	if !s.requirePeer(w, r) {
		return
	}
	jws, etag, err := s.Revoker.List(r.Context())
	if err != nil {
		internalError(w, r, err)
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/jwt")
	_, _ = io.WriteString(w, jws)
}
