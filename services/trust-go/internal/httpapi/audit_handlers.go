package httpapi

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/epachayan/agentic-mandate/libs/go/problem"
	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

// MaxProofEntries bounds an audit proof (the segment grows with the log after the issuance).
const MaxProofEntries = 10000

// ProofMargin is the slack after until: the segment runs to the first entry later than until + ProofMargin.
const ProofMargin = 60 * time.Second

// maxProofSerials bounds the serial parameters of one proof (a payment, its run and one more).
const maxProofSerials = 3

var serialRe = regexp.MustCompile(`^[0-9a-f]{1,40}$`)

// checkpoint handles GET /v1/audit/checkpoint: the current signed checkpoint of the log.
func (s *Server) checkpoint(w http.ResponseWriter, r *http.Request) {
	if !s.requirePeer(w, r) {
		return
	}
	jws, err := s.Checkpoints.Checkpoint(r.Context())
	if err != nil {
		internalError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/jwt")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = io.WriteString(w, jws)
}

// auditProof handles GET /v1/audit/proof: the log from the first issuance of any of the given
// serials to the head, with a checkpoint signed over exactly the last entry returned (version 1),
// or, with until, a segment that is complete up to until plus its inclusion in the current signed
// tree head (version 2, ADR D26). contracts/evidence.md defines both.
func (s *Server) auditProof(w http.ResponseWriter, r *http.Request) {
	if !s.requirePeer(w, r) {
		return
	}
	serials, until, ok := parseProofQuery(w, r)
	if !ok {
		return
	}
	entries, ok := s.proofSegment(w, r, serials, until)
	if !ok {
		return
	}
	if until == nil {
		s.writeProofV1(w, r, entries)
		return
	}
	s.writeProofV2(w, r, entries)
}

// parseProofQuery reads one to three serial parameters and an optional until (unix seconds).
func parseProofQuery(w http.ResponseWriter, r *http.Request) (serials []string, until *time.Time, ok bool) {
	serials = r.URL.Query()["serial"]
	if len(serials) == 0 || len(serials) > maxProofSerials {
		problem.Write(w, r, http.StatusBadRequest, "invalid_request", "one to three serial parameters")
		return nil, nil, false
	}
	for _, serial := range serials {
		if !serialRe.MatchString(serial) {
			problem.Write(w, r, http.StatusBadRequest, "invalid_request", "serial must be lowercase hex")
			return nil, nil, false
		}
	}
	if u := r.URL.Query().Get("until"); u != "" {
		sec, err := strconv.ParseInt(u, 10, 64)
		if err != nil || sec < 0 {
			problem.Write(w, r, http.StatusBadRequest, "invalid_request", "until must be a unix time in seconds")
			return nil, nil, false
		}
		t := time.Unix(sec, 0)
		until = &t
	}
	return serials, until, true
}

// proofSegment reads the entries from the first logged issuance of serials. With until, the
// segment ends at the first entry later than until + ProofMargin, or at the head: a verifier then
// knows no entry at or before until (a revocation, say) was left out, even with the small
// reordering of entry times that concurrent appends allow.
func (s *Server) proofSegment(w http.ResponseWriter, r *http.Request, serials []string, until *time.Time) ([]audit.Entry, bool) {
	from, err := s.Store.AuditFirstIssue(r.Context(), serials)
	if err != nil {
		internalError(w, r, err)
		return nil, false
	}
	if from == 0 {
		problem.Write(w, r, http.StatusNotFound, "not_found", "no logged issuance for these serials")
		return nil, false
	}
	entries, err := s.Store.AuditFrom(r.Context(), from, MaxProofEntries)
	if err != nil {
		internalError(w, r, err)
		return nil, false
	}
	if until != nil {
		if entries[0].At.After(*until) {
			problem.Write(w, r, http.StatusNotFound, "not_found", "no logged issuance at or before until")
			return nil, false
		}
		limit := until.Add(ProofMargin)
		for i, e := range entries {
			if e.At.After(limit) {
				entries = entries[:i+1]
				break
			}
		}
	}
	if len(entries) > MaxProofEntries {
		problem.Write(w, r, http.StatusUnprocessableEntity, "proof_too_large", fmt.Sprintf("more than %d entries since the issuance", MaxProofEntries))
		return nil, false
	}
	return entries, true
}

// writeProofV1 answers with the segment and a checkpoint signed over exactly its last entry.
func (s *Server) writeProofV1(w http.ResponseWriter, r *http.Request, entries []audit.Entry) {
	last := entries[len(entries)-1]
	checkpoint, err := s.Checkpoints.SignTreeHead(r.Context(), last.Seq, last.Hash)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entriesJSON(entries), "checkpoint": checkpoint})
}

// writeProofV2 answers with the segment, the current signed tree head and the last entry's
// inclusion in it; the chain through prev_hash ties every earlier entry of the segment to that leaf.
func (s *Server) writeProofV2(w http.ResponseWriter, r *http.Request, entries []audit.Entry) {
	last := entries[len(entries)-1]
	treeSize, head, err := s.Store.AuditHead(r.Context())
	if err != nil {
		internalError(w, r, err)
		return
	}
	path, err := s.inclusionPath(r.Context(), last.Seq-1, treeSize)
	if err != nil {
		internalError(w, r, err)
		return
	}
	checkpoint, err := s.Checkpoints.SignTreeHead(r.Context(), treeSize, head)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entriesJSON(entries), "checkpoint": checkpoint,
		"inclusion": map[string]any{"leaf_index": last.Seq - 1, "tree_size": treeSize, "path": path}})
}

// auditInclusion handles GET /v1/audit/inclusion: the audit path of entry seq in the tree of size
// tree_size (RFC 9162 2.1.3), with the entry, so a holder of a signed tree head of that size can
// check it.
func (s *Server) auditInclusion(w http.ResponseWriter, r *http.Request) {
	if !s.requirePeer(w, r) {
		return
	}
	sizes, ok := s.parseTreeSizes(w, r, "seq", "tree_size")
	if !ok {
		return
	}
	seq, treeSize := sizes[0], sizes[1]
	entries, err := s.Store.AuditFrom(r.Context(), seq, 0)
	if err != nil || len(entries) == 0 || entries[0].Seq != seq {
		internalError(w, r, fmt.Errorf("audit entry %d: %w", seq, err))
		return
	}
	path, err := s.inclusionPath(r.Context(), seq-1, treeSize)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entry": entryJSON(entries[0]), "leaf_index": seq - 1, "tree_size": treeSize, "path": path})
}

// auditConsistency handles GET /v1/audit/consistency: a proof that the tree of size first is a
// prefix of the tree of size second (RFC 9162 2.1.4), so a monitor holding two signed tree heads
// can check that history was not rewritten.
func (s *Server) auditConsistency(w http.ResponseWriter, r *http.Request) {
	if !s.requirePeer(w, r) {
		return
	}
	sizes, ok := s.parseTreeSizes(w, r, "first", "second")
	if !ok {
		return
	}
	var proof [][]byte
	err := audit.Resolve(r.Context(), s.Store.AuditNodes, func(src audit.NodeSource) (err error) {
		proof, err = audit.ConsistencyProof(src, sizes[0], sizes[1])
		return err
	})
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"first": sizes[0], "second": sizes[1], "proof": encodeHashes(proof)})
}

// inclusionPath is the audit path of leaf index in the tree of size treeSize, base64url encoded.
func (s *Server) inclusionPath(ctx context.Context, index, treeSize int64) ([]string, error) {
	var path [][]byte
	err := audit.Resolve(ctx, s.Store.AuditNodes, func(src audit.NodeSource) (err error) {
		path, err = audit.InclusionProof(src, index, treeSize)
		return err
	})
	return encodeHashes(path), err
}

// parseTreeSizes reads positive integer query parameters, which must be in order and at most the
// current tree size.
func (s *Server) parseTreeSizes(w http.ResponseWriter, r *http.Request, names ...string) ([]int64, bool) {
	out := make([]int64, len(names))
	for i, name := range names {
		v, err := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
		if err != nil || v < 1 {
			problem.Write(w, r, http.StatusBadRequest, "invalid_request", name+" must be a positive integer")
			return nil, false
		}
		out[i] = v
	}
	treeSize, _, err := s.Store.AuditHead(r.Context())
	if err != nil {
		internalError(w, r, err)
		return nil, false
	}
	for i := range out {
		if out[i] > treeSize || (i > 0 && out[i] < out[i-1]) {
			problem.Write(w, r, http.StatusBadRequest, "invalid_request", fmt.Sprintf("need %s in order and at most the tree size %d", strings.Join(names, " <= "), treeSize))
			return nil, false
		}
	}
	return out, true
}

func encodeHashes(hashes [][]byte) []string {
	out := make([]string, len(hashes))
	for i, h := range hashes {
		out[i] = audit.B64(h)
	}
	return out
}

func entriesJSON(entries []audit.Entry) []map[string]any {
	out := make([]map[string]any, len(entries))
	for i, e := range entries {
		out[i] = entryJSON(e)
	}
	return out
}

// entryJSON is the wire form of an audit entry (contracts/evidence.md).
func entryJSON(e audit.Entry) map[string]any {
	detail := e.Detail
	if detail == nil {
		detail = map[string]string{}
	}
	return map[string]any{"seq": e.Seq, "at": e.At.UTC().Format("2006-01-02T15:04:05.000000Z"), "action": e.Action, "outcome": e.Outcome,
		"workload": e.Workload, "client_id": e.ClientID, "sub": e.Sub, "run_id": e.RunID, "serial": e.Serial, "detail": detail,
		"prev_hash": audit.B64(e.PrevHash), "entry_hash": audit.B64(e.Hash)}
}
