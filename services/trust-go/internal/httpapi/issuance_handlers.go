package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/problem"
	"github.com/epachayan/agentic-mandate/trust/internal/audit"
	"github.com/epachayan/agentic-mandate/trust/internal/issuance"
	"github.com/epachayan/agentic-mandate/trust/internal/policy"
	"github.com/epachayan/agentic-mandate/trust/internal/store"
)

// issueRequest is the body of POST /v1/agents (contracts/delegation.md section 7).
type issueRequest struct {
	Kind           string   `json:"kind"`
	RunID          string   `json:"run_id,omitempty"`
	Parent         string   `json:"parent,omitempty"`
	Scopes         []string `json:"scopes"`
	TTLSeconds     int      `json:"ttl_seconds,omitempty"`
	Currency       string   `json:"currency,omitempty"`
	MaxAmountMinor int64    `json:"max_amount_minor,omitempty"`
	PayeeID        string   `json:"payee_id,omitempty"`
}

// renewRequest is the optional body of POST /v1/agents/{serial}:renew.
type renewRequest struct {
	TTLSeconds int `json:"ttl_seconds,omitempty"`
}

func (s *Server) isIssuer(id string) bool { return slices.Contains(s.Issuers, id) }

// issue handles POST /v1/agents: a run certificate, or a payment certificate under a run certificate.
func (s *Server) issue(w http.ResponseWriter, r *http.Request) {
	call := s.beginMutation(w, r, mutation{action: audit.ActionIssue, peerAllowed: s.isIssuer, blockCheck: true})
	if call == nil {
		return
	}
	var in issueRequest
	if err := decodeStrict(call.body, &in); err != nil {
		s.writeRefusal(w, r, audit.ActionIssue, call, "", policy.RefuseInvalid(err.Error()))
		return
	}
	svc := s.issuance()
	if refusal := svc.Admit(r.Context(), call.caller()); refusal != nil {
		s.writeRefusal(w, r, audit.ActionIssue, call, in.RunID, refusal)
		return
	}
	plan, refusal, err := svc.PlanIssue(r.Context(), call.caller(), issuance.Request{Kind: in.Kind, RunID: in.RunID,
		Parent: in.Parent, Scopes: in.Scopes, TTL: ttlSeconds(in.TTLSeconds), Currency: in.Currency,
		MaxAmountMinor: in.MaxAmountMinor, PayeeID: in.PayeeID})
	if err != nil {
		internalError(w, r, err)
		return
	}
	if refusal != nil {
		s.writeRefusal(w, r, audit.ActionIssue, call, in.RunID, refusal)
		return
	}
	s.issueCertificate(w, r, svc, call, plan)
}

// renew handles POST /v1/agents/{serial}:renew: a new run certificate for the same run, under
// today's policy.
func (s *Server) renew(w http.ResponseWriter, r *http.Request) {
	serial, ok := strings.CutSuffix(r.PathValue("op"), ":renew")
	if !ok {
		problem.Write(w, r, http.StatusNotFound, "not_found", "unknown operation")
		return
	}
	call := s.beginMutation(w, r, mutation{action: audit.ActionRenew, peerAllowed: s.isIssuer, blockCheck: true})
	if call == nil {
		return
	}
	var in renewRequest
	if len(call.body) > 0 {
		if err := decodeStrict(call.body, &in); err != nil {
			s.writeRefusal(w, r, audit.ActionRenew, call, "", policy.RefuseInvalid(err.Error()))
			return
		}
	}
	svc := s.issuance()
	if refusal := svc.Admit(r.Context(), call.caller()); refusal != nil {
		s.writeRefusal(w, r, audit.ActionRenew, call, "", refusal)
		return
	}
	plan, runID, refusal := svc.PlanRenewal(r.Context(), call.caller(), serial, ttlSeconds(in.TTLSeconds))
	if refusal != nil {
		s.writeRefusal(w, r, audit.ActionRenew, call, runID, refusal)
		return
	}
	s.issueCertificate(w, r, svc, call, plan)
}

// issueCertificate signs and stores a planned certificate and replies 201, or answers with the
// replay, conflict or refusal the commit produced.
func (s *Server) issueCertificate(w http.ResponseWriter, r *http.Request, svc *issuance.Service, call *callContext, plan issuance.Plan) {
	claims := plan.Decision.Claims
	issued, refusal, err := svc.Issue(r.Context(), call.caller(), plan, call.idempotency())
	var replay *store.ReplayError
	switch {
	case refusal != nil: // a bad spec, or a kill switch or parent revocation committed meanwhile (CXR-01)
		s.writeRefusal(w, r, plan.Action, call, claims.RunID, refusal)
		return
	case errors.As(err, &replay): // an identical request with this key committed first (CXR-02)
		writeReplay(w, replay.Record.Body)
		return
	case errors.Is(err, store.ErrIdempotencyConflict):
		writeKeyReused(w, r)
		return
	case err != nil:
		internalError(w, r, err)
		return
	}
	slog.InfoContext(r.Context(), "agent certificate issued", "action", plan.Action, "serial", issued.Serial, "kind", claims.Kind,
		"run_id", claims.RunID, "workload", call.peer)
	writeMutationResult(w, http.StatusCreated, issued.Body)
}

// ttlSeconds converts a request's ttl_seconds without overflow: anything above a day maps to a
// duration above every cap, so policy refuses it as ttl_exceeds_cap (CXR-18).
func ttlSeconds(n int) time.Duration {
	if n > 86400 {
		return 24*time.Hour + time.Second
	}
	return time.Duration(n) * time.Second
}
