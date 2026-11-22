package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

// TestAuditProofSignsTheSegment (contracts/evidence.md): the proof for a payment certificate and
// its run starts at the run's issuance, chains entry by entry, and ends at the entry its checkpoint
// signs, even when other decisions come before and after.
func TestAuditProofSignsTheSegment(t *testing.T) {
	h := newHarness(t)
	h.issueRun(t, "u-before", "run_before") // seq 1, not part of the proof
	run := h.issueRun(t, "u1", "run_proof")
	pay := h.call("POST", "/v1/agents", orch, h.token("u1", "mandate-agent", ScopeIssue), "pay:proof:1", h.payBody(run, 1000))
	if pay.status != 201 {
		t.Fatalf("payment: %d %s", pay.status, pay.raw)
	}
	h.issueRun(t, "u-after", "run_after")
	q := "/v1/audit/proof?serial=" + pay.body["serial"].(string) + "&serial=" + run.body["serial"].(string)
	r := h.call("GET", q, gateway, "", "", nil)
	if r.status != 200 {
		t.Fatalf("proof: %d %s", r.status, r.raw)
	}
	var proof struct {
		Entries []struct {
			Seq       int64             `json:"seq"`
			At        string            `json:"at"`
			Action    string            `json:"action"`
			Outcome   string            `json:"outcome"`
			Workload  string            `json:"workload"`
			ClientID  string            `json:"client_id"`
			Sub       string            `json:"sub"`
			RunID     string            `json:"run_id"`
			Serial    string            `json:"serial"`
			Detail    map[string]string `json:"detail"`
			PrevHash  string            `json:"prev_hash"`
			EntryHash string            `json:"entry_hash"`
		} `json:"entries"`
		Checkpoint string `json:"checkpoint"`
	}
	if err := json.Unmarshal(r.raw, &proof); err != nil {
		t.Fatal(err)
	}
	if len(proof.Entries) != 3 || proof.Entries[0].Seq != 2 || proof.Entries[0].Serial != run.body["serial"] {
		t.Fatalf("segment: %+v", proof.Entries)
	}
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	prev := dec(proof.Entries[0].PrevHash)
	for _, e := range proof.Entries {
		at, err := time.Parse("2006-01-02T15:04:05.000000Z", e.At)
		if err != nil {
			t.Fatal(err)
		}
		ae := audit.Entry{Seq: e.Seq, At: at, Action: e.Action, Outcome: e.Outcome, Workload: e.Workload, ClientID: e.ClientID, Sub: e.Sub,
			RunID: e.RunID, Serial: e.Serial, Detail: e.Detail}
		if !bytes.Equal(dec(e.PrevHash), prev) || !bytes.Equal(audit.Hash(prev, ae), dec(e.EntryHash)) {
			t.Fatalf("seq %d does not chain", e.Seq)
		}
		prev = dec(e.EntryHash)
	}
	var cp struct {
		Count    int64  `json:"count"`
		HeadHash string `json:"head_hash"`
		Iss      string `json:"iss"`
	}
	_ = json.Unmarshal([]byte(decodeJWS(t, h, proof.Checkpoint)), &cp)
	last := proof.Entries[len(proof.Entries)-1]
	if cp.Count != last.Seq || cp.HeadHash != last.EntryHash || cp.Iss != "https://trust-authority.mandate.internal" {
		t.Fatalf("checkpoint %+v does not sign seq %d", cp, last.Seq)
	}

	// for tools/mandate-verify: the Python hash of these Go entries must match (generated, not committed)
	jwks, _ := json.Marshal(h.jwk.JWKS())
	sample, _ := json.Marshal(map[string]any{"proof": json.RawMessage(r.raw), "trust_jwks": json.RawMessage(jwks)})
	dir := filepath.Join("..", "..", "..", "..", "contracts", "testdata", "generated")
	if err := os.MkdirAll(dir, 0o755); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "trust-audit-proof.json"), sample, 0o644)
	}

	for name, c := range map[string]struct {
		path, peer string
		status     int
	}{
		"no peer":      {q, "", 403},
		"unknown":      {"/v1/audit/proof?serial=abc123", orch, 404},
		"not hex":      {"/v1/audit/proof?serial=XYZ", orch, 400},
		"no serial":    {"/v1/audit/proof", orch, 400},
		"four serials": {"/v1/audit/proof?serial=a&serial=b&serial=c&serial=d", orch, 400},
	} {
		if got := h.call("GET", c.path, c.peer, "", "", nil); got.status != c.status {
			t.Errorf("%s: %d, want %d (%s)", name, got.status, c.status, got.raw)
		}
	}
}

// TestAuditProofAfterRenewalStartsAtTheRenewal: the orchestrator renews its run certificate after
// a long approval wait and issues the payment certificate under the renewed one. The proof for that
// payment must start at the renewal, which is the renewed certificate's issuance.
func TestAuditProofAfterRenewalStartsAtTheRenewal(t *testing.T) {
	h := newHarness(t)
	run := h.issueRun(t, "u1", "run_long") // seq 1
	tok := h.token("u1", "mandate-agent", ScopeIssue)
	renewed := h.call("POST", "/v1/agents/"+run.body["serial"].(string)+":renew", orch, tok, "renew:run_long:1", nil) // seq 2
	if renewed.status != 201 {
		t.Fatalf("renew: %d %s", renewed.status, renewed.raw)
	}
	pay := h.call("POST", "/v1/agents", orch, tok, "pay:long:1", h.payBody(renewed, 1000)) // seq 3
	if pay.status != 201 {
		t.Fatalf("payment under the renewed run: %d %s", pay.status, pay.raw)
	}
	r := h.call("GET", "/v1/audit/proof?serial="+pay.body["serial"].(string)+"&serial="+renewed.body["serial"].(string), gateway, "", "", nil)
	if r.status != 200 {
		t.Fatalf("proof: %d %s", r.status, r.raw)
	}
	var proof struct {
		Entries []struct {
			Seq    int64  `json:"seq"`
			Action string `json:"action"`
			Serial string `json:"serial"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(r.raw, &proof); err != nil {
		t.Fatal(err)
	}
	if len(proof.Entries) != 2 || proof.Entries[0].Action != audit.ActionRenew || proof.Entries[0].Serial != renewed.body["serial"] ||
		proof.Entries[1].Serial != pay.body["serial"] {
		t.Fatalf("segment must start at the renewal: %+v", proof.Entries)
	}
}
