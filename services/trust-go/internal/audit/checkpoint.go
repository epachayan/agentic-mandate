package audit

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/epachayan/agentic-mandate/trust/internal/keys"
)

// CheckpointTyp is the JWS typ of a signed checkpoint.
const CheckpointTyp = "mandate-checkpoint+jwt"

// Head reads the current head of the log.
type Head interface {
	AuditHead(ctx context.Context) (int64, []byte, error)
}

// Checkpointer signs the current head (contracts/delegation.md section 9), cached for MaxAge.
type Checkpointer struct {
	Log    Head
	Key    *keys.JWSKey
	Issuer string
	Now    func() time.Time
	MaxAge time.Duration

	mu    sync.Mutex
	jws   string
	count int64
	at    time.Time
}

// Nodes is implemented by a log that stores its Merkle tree (ADR D26). When the checkpointer's Log
// implements it, every checkpoint is also a signed tree head: tree_size (= count) and root_hash.
type Nodes interface {
	AuditNodes(ctx context.Context, coords []Coord) (map[Coord][]byte, error)
}

// SignTreeHead signs a checkpoint over a given (count, head) of the log, not cached. Used for
// proofs: the checkpoint then signs exactly the last entry of the segment returned with it, even if
// the log has grown since; a checkpoint over a prefix stays true.
func (c *Checkpointer) SignTreeHead(ctx context.Context, count int64, head []byte) (string, error) {
	payload, err := c.payload(ctx, count, head)
	if err != nil {
		return "", err
	}
	return c.Key.Sign(CheckpointTyp, payload)
}

// TreeRoot is the Merkle root of the first n entries of the checkpointer's log.
func (c *Checkpointer) TreeRoot(ctx context.Context, n int64) ([]byte, error) {
	nodes, ok := c.Log.(Nodes)
	if !ok {
		return nil, errors.New("audit log keeps no Merkle tree")
	}
	var root []byte
	err := Resolve(ctx, nodes.AuditNodes, func(src NodeSource) (err error) {
		root, err = Root(src, n)
		return err
	})
	return root, err
}

func (c *Checkpointer) payload(ctx context.Context, count int64, head []byte) ([]byte, error) {
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	m := map[string]any{"iss": c.Issuer, "head_hash": B64(head), "count": count, "at": now.Unix()}
	if _, ok := c.Log.(Nodes); ok {
		root, err := c.TreeRoot(ctx, count)
		if err != nil {
			return nil, err
		}
		m["tree_size"], m["root_hash"] = count, B64(root)
	}
	return json.Marshal(m)
}

// Checkpoint returns a signed checkpoint not older than MaxAge (default 5 s).
func (c *Checkpointer) Checkpoint(ctx context.Context) (string, error) {
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	maxAge := c.MaxAge
	if maxAge == 0 {
		maxAge = 5 * time.Second
	}
	count, head, err := c.Log.AuditHead(ctx)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jws != "" && c.count == count && now.Sub(c.at) < maxAge {
		return c.jws, nil
	}
	payload, err := c.payload(ctx, count, head)
	if err != nil {
		return "", err
	}
	jws, err := c.Key.Sign(CheckpointTyp, payload)
	if err != nil {
		return "", err
	}
	c.jws, c.count, c.at = jws, count, now
	return jws, nil
}
