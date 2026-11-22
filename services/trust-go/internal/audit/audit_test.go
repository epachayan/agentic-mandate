package audit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/epachayan/agentic-mandate/trust/internal/keys"
)

type fixedHead struct {
	n int64
	h []byte
}

func (f *fixedHead) AuditHead(context.Context) (int64, []byte, error) { return f.n, f.h, nil }

func TestChainAndVerify(t *testing.T) {
	var log []Entry
	prev, seq := Genesis, int64(0)
	for i := range 3 {
		e := Entry{At: time.Unix(1762500000+int64(i), 123456789), Action: ActionIssue, Outcome: OutcomeOK, Sub: "u1", Detail: map[string]string{"i": "x"}}
		Chain(seq, prev, &e)
		log = append(log, e)
		prev, seq = e.Hash, e.Seq
	}
	head, err := Verify(log)
	if err != nil || string(head) != string(log[2].Hash) {
		t.Fatal(err)
	}
	log[1].Detail["i"] = "y"
	if _, err := Verify(log); !errors.Is(err, ErrBroken) {
		t.Fatal("changed detail not detected")
	}
	log[1].Detail["i"] = "x"
	log[2].Seq = 5
	if _, err := Verify(log); !errors.Is(err, ErrBroken) {
		t.Fatal("sequence gap not detected")
	}
}

func TestCheckpointSignsHead(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jk, _ := keys.New(k, "")
	head := &fixedHead{n: 7, h: make([]byte, 32)}
	now := time.Unix(1762500000, 0)
	c := &Checkpointer{Log: head, Key: jk, Issuer: "iss", Now: func() time.Time { return now }}
	jws, err := c.Checkpoint(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	obj, _ := jose.ParseSignedCompact(jws, []jose.SignatureAlgorithm{jose.ES256})
	payload, err := obj.Verify(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(payload, &m)
	if m["count"].(float64) != 7 || m["head_hash"] != B64(head.h) || obj.Signatures[0].Protected.ExtraHeaders[jose.HeaderType] != CheckpointTyp {
		t.Fatalf("checkpoint %v", m)
	}
	head.n = 8
	jws2, _ := c.Checkpoint(context.Background())
	if jws2 == jws {
		t.Fatal("checkpoint not refreshed after the head moved")
	}
}
