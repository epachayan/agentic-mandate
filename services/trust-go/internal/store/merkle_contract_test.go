package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/epachayan/agentic-mandate/trust/internal/audit"
)

// naiveRoot is RFC 6962 MTH over the entry hashes, written straight from the definition.
func naiveRoot(hs [][]byte) []byte {
	switch len(hs) {
	case 0:
		h := sha256.Sum256(nil)
		return h[:]
	case 1:
		return audit.LeafHash(hs[0])
	}
	k := 1
	for k*2 < len(hs) {
		k *= 2
	}
	return audit.NodeHash(naiveRoot(hs[:k]), naiveRoot(hs[k:]))
}

func storedRoot(t *testing.T, s Store, n int64) []byte {
	t.Helper()
	var root []byte
	err := audit.Resolve(context.Background(), s.AuditNodes, func(src audit.NodeSource) (err error) {
		root, err = audit.Root(src, n)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// TestAuditMerkleContract: every append stores the nodes it completes, so the root of every prefix
// computed from stored nodes equals the root computed from the entry hashes.
func TestAuditMerkleContract(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			for i := 0; i < 37; i++ {
				if err := s.Deny(ctx, entry(audit.ActionIssue, fmt.Sprintf("s%d", i))); err != nil {
					t.Fatal(err)
				}
			}
			log, _ := s.Audit(ctx)
			hs := make([][]byte, len(log))
			for i, e := range log {
				hs[i] = e.Hash
			}
			for n := int64(0); n <= int64(len(hs)); n++ {
				if got := storedRoot(t, s, n); !bytes.Equal(got, naiveRoot(hs[:n])) {
					t.Fatalf("root of %d differs", n)
				}
			}
			// an inclusion proof from stored nodes verifies against the naive root
			var path [][]byte
			_ = audit.Resolve(ctx, s.AuditNodes, func(src audit.NodeSource) (err error) {
				path, err = audit.InclusionProof(src, 20, 37)
				return err
			})
			if err := audit.VerifyInclusion(20, 37, audit.LeafHash(hs[20]), path, naiveRoot(hs)); err != nil {
				t.Fatal(err)
			}
			// nothing beyond the log is stored
			if got, _ := s.AuditNodes(ctx, []audit.Coord{{Level: 0, Index: 37}}); len(got) != 0 {
				t.Fatal("a leaf beyond the log")
			}
		})
	}
}

// TestMerkleBackfillOfOlderRows: rows written before migration 0003 get their nodes from Migrate,
// identical to the nodes written at append time; running it again changes nothing.
func TestMerkleBackfillOfOlderRows(t *testing.T) {
	s, ok := stores(t)["postgres"]
	if !ok {
		t.Skip("MANDATE_TEST_PG_DSN not set")
	}
	pg := s.(*Postgres)
	ctx := context.Background()
	for i := 0; i < 13; i++ {
		_ = pg.Deny(ctx, entry(audit.ActionIssue, fmt.Sprintf("b%d", i)))
	}
	before := storedRoot(t, pg, 13)
	// keep the first five leaves' nodes, as if the log had grown on the old schema since
	if _, err := pg.pool.Exec(ctx, `DELETE FROM audit_merkle_nodes WHERE (idx + 1) * (1 << level) > 5`); err != nil {
		t.Fatal(err)
	}
	if got, _ := pg.AuditNodes(ctx, []audit.Coord{{Level: 0, Index: 12}}); len(got) != 0 {
		t.Fatal("delete did not simulate the old schema")
	}
	for i := 0; i < 2; i++ {
		if err := pg.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(storedRoot(t, pg, 13), before) {
		t.Fatal("backfilled tree differs")
	}
	var n int
	_ = pg.pool.QueryRow(ctx, `SELECT count(*) FROM audit_merkle_nodes`).Scan(&n)
	if n != 13+6+3+1 { // 13 leaves, 6 pairs, 3 fours, 1 eight
		t.Fatalf("%d nodes after backfill", n)
	}
	// appends after the backfill continue the same tree
	_ = pg.Deny(ctx, entry(audit.ActionIssue, "after"))
	log, _ := pg.Audit(ctx)
	hs := make([][]byte, len(log))
	for i, e := range log {
		hs[i] = e.Hash
	}
	if !bytes.Equal(storedRoot(t, pg, 14), naiveRoot(hs)) {
		t.Fatal("append after backfill")
	}
}
