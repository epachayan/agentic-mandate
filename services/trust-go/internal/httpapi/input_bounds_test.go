package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/epachayan/agentic-mandate/trust/internal/policy"
)

// CXR-18: ttl_seconds is range-checked before it becomes a time.Duration, so a huge value is
// ttl_exceeds_cap and never wraps into a short, accepted TTL.
func TestHugeTTLIsRefusedNotWrapped(t *testing.T) {
	h := newHarness(t)
	tok := h.token("u-ttl", "mandate-agent", ScopeIssue)
	for i, ttl := range []int64{18446744075, 9223372037, 3601} {
		b := runBody("run_ttl")
		b["ttl_seconds"] = ttl
		r := h.call("POST", "/v1/agents", orch, tok, "run:ttl:"+string(rune('a'+i)), b)
		if r.status != 422 || r.problem() != policy.TTLExceedsCap {
			t.Fatalf("ttl_seconds %d: %d %s", ttl, r.status, r.raw)
		}
	}
	run := h.issueRun(t, "u-ttl", "run_ttl_ok")
	r := h.call("POST", "/v1/agents/"+run.body["serial"].(string)+":renew", orch, tok, "renew:ttl", map[string]any{"ttl_seconds": 18446744075})
	if r.status != 422 || r.problem() != policy.TTLExceedsCap {
		t.Fatalf("renew with a huge ttl: %d %s", r.status, r.raw)
	}
}

// CXR-19: strict JSON means exactly one object: trailing delimiters, a second value and duplicate
// keys are invalid_request.
func TestStrictJSONRejectsTrailingDataAndDuplicateKeys(t *testing.T) {
	h := newHarness(t)
	tok := h.token("u-json", "mandate-agent", ScopeIssue)
	good, _ := json.Marshal(runBody("run_json"))
	for i, raw := range [][]byte{
		append(append([]byte{}, good...), ']'),
		append(append([]byte{}, good...), '}'),
		append(append([]byte{}, good...), []byte(`{"kind":"run"}`)...),
		bytes.Replace(good, []byte(`{"currency"`), []byte(`{"kind":"payment","currency"`), 1),
	} {
		req, _ := http.NewRequest("POST", h.srv.URL+"/v1/agents", bytes.NewReader(raw))
		req.Header.Set("X-Test-Peer", orch)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Idempotency-Key", "run:json:"+string(rune('a'+i)))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 400 {
			t.Fatalf("case %d (%s): status %d", i, raw[len(raw)-20:], res.StatusCode)
		}
	}
}
