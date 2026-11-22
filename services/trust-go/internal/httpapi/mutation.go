package httpapi

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"regexp"

	"github.com/epachayan/agentic-mandate/libs/go/auth"
	"github.com/epachayan/agentic-mandate/libs/go/problem"
	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/issuance"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
)

// maxBodyBytes bounds the body of a mutating call.
const maxBodyBytes = 16 << 10

var idempotencyKeyRe = regexp.MustCompile(`^[A-Za-z0-9_\-:.]{8,255}$`)

// callContext is what the front half of a mutating call established: the mTLS peer and its key,
// the token's principal, the Idempotency-Key, the request fingerprint and the body.
type callContext struct {
	peer           string
	peerKey        crypto.PublicKey
	principal      auth.Principal
	idempotencyKey string
	fingerprint    string
	body           []byte
}

func (c *callContext) caller() issuance.Caller {
	return issuance.Caller{Workload: c.peer, PublicKey: c.peerKey, Principal: c.principal}
}

func (c *callContext) idempotency() issuance.Idempotency {
	return issuance.Idempotency{Key: c.idempotencyKey, Fingerprint: c.fingerprint}
}

// mutation says how beginMutation treats one route.
type mutation struct {
	action      string            // audit action of a denial
	peerAllowed func(string) bool // nil: any peer
	blockCheck  bool              // apply the kill switch before a replay (issue and renew)
}

// beginMutation authenticates the peer, reads the body and resolves idempotency. It writes the
// response and returns nil when the request is finished (error or replay).
// For issue and renew (blockCheck) the kill switch applies before a replay too, and the fingerprint
// binds the key to the token subject, so a replay never hands one user's certificate to another
// user or to a blocked principal (CXR-26).
func (s *Server) beginMutation(w http.ResponseWriter, r *http.Request, m mutation) *callContext {
	peer, peerKey, err := s.peer(r)
	if err != nil {
		problem.Write(w, r, http.StatusForbidden, "peer_unknown", "no SPIFFE peer")
		return nil
	}
	principal, _ := auth.FromContext(r.Context())
	if m.peerAllowed != nil && !m.peerAllowed(peer) {
		s.recordDenial(r.Context(), m.action, peer, principal, "", "", "peer_not_permitted")
		problem.Write(w, r, http.StatusForbidden, "peer_not_permitted", "this workload may not call "+r.URL.Path)
		return nil
	}
	key := r.Header.Get("Idempotency-Key")
	if !idempotencyKeyRe.MatchString(key) {
		problem.Write(w, r, http.StatusBadRequest, "idempotency_key_required", "Idempotency-Key header: 8-255 of [A-Za-z0-9_-:.]")
		return nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		problem.Write(w, r, http.StatusRequestEntityTooLarge, "invalid_request", "body too large")
		return nil
	}
	call := &callContext{peer: peer, peerKey: peerKey, principal: principal, idempotencyKey: key,
		fingerprint: fingerprint(r.URL.Path, principal.Subject, body), body: body}
	if m.blockCheck && !s.admitUnblocked(w, r, m.action, call) {
		return nil
	}
	prior, err := s.Store.Idempotency(r.Context(), peer, key)
	if err != nil {
		internalError(w, r, err)
		return nil
	}
	if prior != nil {
		if prior.Fingerprint != call.fingerprint {
			writeKeyReused(w, r)
			return nil
		}
		writeReplay(w, prior.Body)
		return nil
	}
	return call
}

// fingerprint binds an Idempotency-Key to the route, the token subject and the exact body.
func fingerprint(path, subject string, body []byte) string {
	sum := sha256.Sum256(append([]byte(path+"\n"+subject+"\n"), body...))
	return hex.EncodeToString(sum[:])
}

// admitUnblocked refuses a blocked user or workload, failing closed when the check is unavailable.
func (s *Server) admitUnblocked(w http.ResponseWriter, r *http.Request, action string, call *callContext) bool {
	blocked, err := s.Store.Blocked(r.Context(), call.principal.Subject, call.peer, s.now())
	if err == nil && !blocked {
		return true
	}
	refusal := policy.RefuseBlocked("the user or workload")
	if err != nil {
		refusal = policy.RefuseInvalid("block check unavailable") // fail closed
	}
	s.writeRefusal(w, r, action, call, "", refusal)
	return false
}

// writeReplay returns a stored idempotent response.
func writeReplay(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Idempotent-Replay", "true")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// writeKeyReused answers a request whose Idempotency-Key already holds another request.
func writeKeyReused(w http.ResponseWriter, r *http.Request) {
	problem.Write(w, r, http.StatusUnprocessableEntity, "idempotency_key_reused", "Idempotency-Key was used with another request")
}

// writeRefusal audits a refusal and answers with its problem type and status.
func (s *Server) writeRefusal(w http.ResponseWriter, r *http.Request, action string, call *callContext, runID string, refusal *policy.Refusal) {
	s.recordDenial(r.Context(), action, call.peer, call.principal, runID, "", refusal.Type)
	problem.Write(w, r, refusal.Status, refusal.Type, refusal.Detail)
}

// recordDenial appends a deny entry to the audit log. A failed append is logged, not returned: the
// caller is refused either way.
func (s *Server) recordDenial(ctx context.Context, action, peer string, principal auth.Principal, runID, serial, typ string) {
	e := audit.Entry{At: s.now(), Action: action, Outcome: audit.OutcomeDeny, Workload: peer, ClientID: principal.ClientID,
		Sub: principal.Subject, RunID: runID, Serial: serial, Detail: map[string]string{"type": typ}}
	if err := s.Store.Deny(ctx, e); err != nil {
		slog.ErrorContext(ctx, "audit append failed for a denial", "err", err, "type", typ)
	}
}

// writeMutationResult answers a committed mutation with its stored body.
func writeMutationResult(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
