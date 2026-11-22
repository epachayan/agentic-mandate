package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

type sth struct {
	Count    int64  `json:"count"`
	HeadHash string `json:"head_hash"`
	TreeSize int64  `json:"tree_size"`
	RootHash string `json:"root_hash"`
}

func b64d(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func b64dAll(t *testing.T, ss []string) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = b64d(t, s)
	}
	return out
}

func (h *harness) checkpoint(t *testing.T) (string, sth) {
	t.Helper()
	r := h.call("GET", "/v1/audit/checkpoint", gateway, "", "", nil)
	if r.status != 200 {
		t.Fatalf("checkpoint: %d %s", r.status, r.raw)
	}
	var c sth
	_ = json.Unmarshal([]byte(decodeJWS(t, h, string(r.raw))), &c)
	if c.TreeSize != c.Count || c.RootHash == "" {
		t.Fatalf("checkpoint is not a signed tree head: %+v", c)
	}
	return string(r.raw), c
}

// TestSignedTreeHeadsAreConsistent: two checkpoints taken as the log grows are proven consistent
// by GET /v1/audit/consistency, and an entry's inclusion in each by GET /v1/audit/inclusion.
func TestSignedTreeHeadsAreConsistent(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 5; i++ {
		h.issueRun(t, "u1", fmt.Sprintf("run_c%d", i))
	}
	oldJWS, old := h.checkpoint(t)
	for i := 5; i < 12; i++ {
		h.issueRun(t, "u1", fmt.Sprintf("run_c%d", i))
	}
	newJWS, cur := h.checkpoint(t)
	if old.TreeSize != 5 || cur.TreeSize != 12 {
		t.Fatalf("sizes %d %d", old.TreeSize, cur.TreeSize)
	}
	r := h.call("GET", "/v1/audit/consistency?first=5&second=12", orch, "", "", nil)
	if r.status != 200 {
		t.Fatalf("consistency: %d %s", r.status, r.raw)
	}
	var cp struct {
		First, Second int64
		Proof         []string
	}
	_ = json.Unmarshal(r.raw, &cp)
	if err := audit.VerifyConsistency(5, 12, b64d(t, old.RootHash), b64d(t, cur.RootHash), b64dAll(t, cp.Proof)); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int64{5, 12} {
		root := map[int64]string{5: old.RootHash, 12: cur.RootHash}[size]
		r := h.call("GET", "/v1/audit/inclusion?seq=3&tree_size="+strconv.FormatInt(size, 10), orch, "", "", nil)
		if r.status != 200 {
			t.Fatalf("inclusion: %d %s", r.status, r.raw)
		}
		var in struct {
			Entry     map[string]any `json:"entry"`
			LeafIndex int64          `json:"leaf_index"`
			TreeSize  int64          `json:"tree_size"`
			Path      []string       `json:"path"`
		}
		_ = json.Unmarshal(r.raw, &in)
		leaf := audit.LeafHash(b64d(t, in.Entry["entry_hash"].(string)))
		if in.LeafIndex != 2 || in.TreeSize != size || audit.VerifyInclusion(2, size, leaf, b64dAll(t, in.Path), b64d(t, root)) != nil {
			t.Fatalf("inclusion of seq 3 in %d: %s", size, r.raw)
		}
	}

	// for tools/mandate-verify: two signed tree heads and the proof between them (generated, not committed)
	jwks, _ := json.Marshal(h.jwk.JWKS())
	sample, _ := json.Marshal(map[string]any{"old": oldJWS, "new": newJWS, "proof": json.RawMessage(r.raw), "trust_jwks": json.RawMessage(jwks)})
	dir := filepath.Join("..", "..", "..", "..", "contracts", "testdata", "generated")
	if err := os.MkdirAll(dir, 0o755); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "trust-audit-consistency.json"), sample, 0o644)
	}

	for name, c := range map[string]struct {
		path, peer string
		status     int
	}{
		"consistency no peer":    {"/v1/audit/consistency?first=5&second=12", "", 403},
		"consistency reversed":   {"/v1/audit/consistency?first=12&second=5", orch, 400},
		"consistency zero":       {"/v1/audit/consistency?first=0&second=5", orch, 400},
		"consistency beyond":     {"/v1/audit/consistency?first=5&second=13", orch, 400},
		"consistency not number": {"/v1/audit/consistency?first=x&second=5", orch, 400},
		"inclusion no peer":      {"/v1/audit/inclusion?seq=1&tree_size=5", "", 403},
		"inclusion seq > size":   {"/v1/audit/inclusion?seq=6&tree_size=5", orch, 400},
		"inclusion beyond":       {"/v1/audit/inclusion?seq=1&tree_size=13", orch, 400},
		"inclusion missing":      {"/v1/audit/inclusion?tree_size=5", orch, 400},
	} {
		if got := h.call("GET", c.path, c.peer, "", "", nil); got.status != c.status {
			t.Errorf("%s: %d, want %d (%s)", name, got.status, c.status, got.raw)
		}
	}
}

// TestAuditProofUntilEndsAtAcceptance (evidence version 2): with until, the segment stops at the
// first entry later than until + ProofMargin (or the head), and its last entry is proven included in
// the current signed tree head, however much the log grew afterwards.
func TestAuditProofUntilEndsAtAcceptance(t *testing.T) {
	h := newHarness(t)
	clock := time.Now().Truncate(time.Second)
	h.api.Now = func() time.Time { return clock }
	h.issueRun(t, "u-before", "run_before")
	run := h.issueRun(t, "u1", "run_until")
	pay := h.call("POST", "/v1/agents", orch, h.token("u1", "mandate-agent", ScopeIssue), "pay:until:1", h.payBody(run, 1000))
	if pay.status != 201 {
		t.Fatalf("payment: %d %s", pay.status, pay.raw)
	}
	accepted := clock.Unix()
	clock = clock.Add(30 * time.Second)
	h.issueRun(t, "u-soon", "run_within_margin") // seq 4, within the margin: kept
	clock = clock.Add(ProofMargin)
	for i := 0; i < 5; i++ { // seq 5 to 9, past the margin: only the first is kept
		h.issueRun(t, "u-after", fmt.Sprintf("run_after%d", i))
	}
	q := "/v1/audit/proof?serial=" + pay.body["serial"].(string) + "&serial=" + run.body["serial"].(string)
	r := h.call("GET", q+"&until="+strconv.FormatInt(accepted, 10), gateway, "", "", nil)
	if r.status != 200 {
		t.Fatalf("proof: %d %s", r.status, r.raw)
	}
	var proof struct {
		Entries []struct {
			Seq       int64  `json:"seq"`
			EntryHash string `json:"entry_hash"`
		} `json:"entries"`
		Checkpoint string `json:"checkpoint"`
		Inclusion  struct {
			LeafIndex int64    `json:"leaf_index"`
			TreeSize  int64    `json:"tree_size"`
			Path      []string `json:"path"`
		} `json:"inclusion"`
	}
	_ = json.Unmarshal(r.raw, &proof)
	if len(proof.Entries) != 4 || proof.Entries[0].Seq != 2 || proof.Entries[3].Seq != 5 {
		t.Fatalf("segment must stop at the first entry past acceptance + margin: %+v", proof.Entries)
	}
	var head sth
	_ = json.Unmarshal([]byte(decodeJWS(t, h, proof.Checkpoint)), &head)
	last := proof.Entries[3]
	if head.TreeSize != 9 || proof.Inclusion.TreeSize != 9 || proof.Inclusion.LeafIndex != 4 {
		t.Fatalf("tree head %+v inclusion %+v", head, proof.Inclusion)
	}
	if err := audit.VerifyInclusion(4, 9, audit.LeafHash(b64d(t, last.EntryHash)), b64dAll(t, proof.Inclusion.Path), b64d(t, head.RootHash)); err != nil {
		t.Fatal(err)
	}
	// nothing past the margin yet: the segment runs to the head
	r2 := h.call("GET", q+"&until="+strconv.FormatInt(clock.Unix(), 10), gateway, "", "", nil)
	var toHead struct {
		Entries []struct {
			Seq int64 `json:"seq"`
		} `json:"entries"`
	}
	_ = json.Unmarshal(r2.raw, &toHead)
	if r2.status != 200 || len(toHead.Entries) != 8 || toHead.Entries[7].Seq != 9 {
		t.Fatalf("until near the head: %d %s", r2.status, r2.raw)
	}

	// for tools/mandate-verify: a version 2 proof served by Go (generated, not committed)
	jwks, _ := json.Marshal(h.jwk.JWKS())
	sample, _ := json.Marshal(map[string]any{"proof": json.RawMessage(r.raw), "trust_jwks": json.RawMessage(jwks)})
	dir := filepath.Join("..", "..", "..", "..", "contracts", "testdata", "generated")
	if err := os.MkdirAll(dir, 0o755); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "trust-audit-proof-v2.json"), sample, 0o644)
	}

	for name, c := range map[string]struct {
		path   string
		status int
	}{
		"until before issuance": {q + "&until=" + strconv.FormatInt(accepted-3600, 10), 404},
		"until not a number":    {q + "&until=soon", 400},
		"until negative":        {q + "&until=-1", 400},
	} {
		if got := h.call("GET", c.path, gateway, "", "", nil); got.status != c.status {
			t.Errorf("%s: %d, want %d (%s)", name, got.status, c.status, got.raw)
		}
	}
}
