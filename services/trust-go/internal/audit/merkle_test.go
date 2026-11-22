package audit

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type merkleVectors struct {
	LeafInputs []string `json:"leaf_inputs"`
	Roots      []struct {
		Size int64  `json:"size"`
		Root string `json:"root"`
	} `json:"roots"`
	Inclusion []struct {
		Index int64    `json:"index"`
		Size  int64    `json:"size"`
		Path  []string `json:"path"`
	} `json:"inclusion"`
	Consistency []struct {
		First  int64    `json:"first"`
		Second int64    `json:"second"`
		Proof  []string `json:"proof"`
	} `json:"consistency"`
	RFC struct {
		LeafInputs []string `json:"leaf_inputs"`
		Roots      []string `json:"roots"`
	} `json:"rfc6962_reference"`
}

func loadMerkle(t *testing.T) merkleVectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "contracts", "testdata", "merkle-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v merkleVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// tree is an in-memory node store built only through AppendNodes, as the stores build theirs.
type tree map[Coord][]byte

func (tr tree) src(c Coord) ([]byte, error) {
	if h, ok := tr[c]; ok {
		return h, nil
	}
	return nil, errors.New("missing node")
}

func buildTree(t *testing.T, inputs [][]byte) tree {
	t.Helper()
	tr := tree{}
	for i, in := range inputs {
		nodes, err := AppendNodes(int64(i), LeafHash(in), tr.src)
		if err != nil {
			t.Fatal(err)
		}
		for c, h := range nodes {
			tr[c] = h
		}
	}
	return tr
}

func inputs(t *testing.T, v merkleVectors) [][]byte {
	out := make([][]byte, len(v.LeafInputs))
	for i, s := range v.LeafInputs {
		out[i] = unhex(t, s)
	}
	return out
}

func hexes(t *testing.T, ss []string) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = unhex(t, s)
	}
	return out
}

func TestMerkleRootsMatchIndependentVectors(t *testing.T) {
	v := loadMerkle(t)
	tr := buildTree(t, inputs(t, v))
	for _, r := range v.Roots {
		got, err := Root(tr.src, r.Size)
		if err != nil || hex.EncodeToString(got) != r.Root {
			t.Fatalf("root of %d: %x %v, want %s", r.Size, got, err, r.Root)
		}
	}
	// pinned independently of the generator: SHA-256("") and the RFC 6962 eight-leaf reference root
	if hex.EncodeToString(EmptyRoot) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("empty root")
	}
	rfc := buildTree(t, hexes(t, v.RFC.LeafInputs))
	for n, want := range v.RFC.Roots {
		got, _ := Root(rfc.src, int64(n+1))
		if hex.EncodeToString(got) != want {
			t.Fatalf("rfc root %d", n+1)
		}
	}
	if got, _ := Root(rfc.src, 8); hex.EncodeToString(got) != "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328" {
		t.Fatalf("RFC 6962 reference root: %x", got)
	}
}

func TestMerkleInclusionProofs(t *testing.T) {
	v := loadMerkle(t)
	in := inputs(t, v)
	tr := buildTree(t, in)
	for _, c := range v.Inclusion {
		got, err := InclusionProof(tr.src, c.Index, c.Size)
		if err != nil {
			t.Fatal(err)
		}
		want := hexes(t, c.Path)
		if len(got) != len(want) {
			t.Fatalf("path %d/%d: length %d want %d", c.Index, c.Size, len(got), len(want))
		}
		for i := range got {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("path %d/%d differs at %d", c.Index, c.Size, i)
			}
		}
		root, _ := Root(tr.src, c.Size)
		leaf := LeafHash(in[c.Index])
		if err := VerifyInclusion(c.Index, c.Size, leaf, want, root); err != nil {
			t.Fatalf("verify %d/%d: %v", c.Index, c.Size, err)
		}
		// tamper: every path node, the leaf, the index and the size
		for i := range want {
			bad := cloneAll(want)
			bad[i][0] ^= 1
			if VerifyInclusion(c.Index, c.Size, leaf, bad, root) == nil {
				t.Fatalf("tampered path node %d of %d/%d accepted", i, c.Index, c.Size)
			}
		}
		if VerifyInclusion(c.Index, c.Size, LeafHash(in[c.Index+1]), want, root) == nil {
			t.Fatalf("other leaf accepted at %d/%d", c.Index, c.Size)
		}
		if c.Size > 1 && VerifyInclusion((c.Index+1)%c.Size, c.Size, leaf, want, root) == nil {
			t.Fatalf("other index accepted at %d/%d", c.Index, c.Size)
		}
		if VerifyInclusion(c.Index, c.Size, leaf, append(cloneAll(want), root), root) == nil {
			t.Fatalf("over-long path accepted at %d/%d", c.Index, c.Size)
		}
		if len(want) > 0 && VerifyInclusion(c.Index, c.Size, leaf, want[:len(want)-1], root) == nil {
			t.Fatalf("short path accepted at %d/%d", c.Index, c.Size)
		}
	}
	if VerifyInclusion(3, 3, LeafHash(in[0]), nil, EmptyRoot) == nil {
		t.Fatal("index outside the tree accepted")
	}
}

func TestMerkleConsistencyProofs(t *testing.T) {
	v := loadMerkle(t)
	in := inputs(t, v)
	tr := buildTree(t, in)
	for _, c := range v.Consistency {
		got, err := ConsistencyProof(tr.src, c.First, c.Second)
		if err != nil {
			t.Fatal(err)
		}
		want := hexes(t, c.Proof)
		if len(got) != len(want) {
			t.Fatalf("proof %d->%d: length %d want %d", c.First, c.Second, len(got), len(want))
		}
		for i := range got {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("proof %d->%d differs at %d", c.First, c.Second, i)
			}
		}
		r1, _ := Root(tr.src, c.First)
		r2, _ := Root(tr.src, c.Second)
		if err := VerifyConsistency(c.First, c.Second, r1, r2, want); err != nil {
			t.Fatalf("verify %d->%d: %v", c.First, c.Second, err)
		}
		for i := range want {
			bad := cloneAll(want)
			bad[i][0] ^= 1
			if VerifyConsistency(c.First, c.Second, r1, r2, bad) == nil {
				t.Fatalf("tampered proof node %d of %d->%d accepted", i, c.First, c.Second)
			}
		}
		if c.First < c.Second {
			other := append([]byte(nil), r1...)
			other[0] ^= 1
			if VerifyConsistency(c.First, c.Second, other, r2, want) == nil {
				t.Fatalf("wrong first root accepted %d->%d", c.First, c.Second)
			}
		}
	}
}

// TestConsistencyFailsWhenHistoryIsRewritten: a log that changes one old entry and keeps growing
// cannot prove it extends a checkpoint taken before the change.
func TestConsistencyFailsWhenHistoryIsRewritten(t *testing.T) {
	v := loadMerkle(t)
	honest := inputs(t, v)[:40]
	tr := buildTree(t, honest)
	old, _ := Root(tr.src, 21) // checkpoint signed at size 21
	for _, rewritten := range []int{0, 7, 20} {
		forged := cloneAll(honest)
		forged[rewritten][5] ^= 0x80
		ft := buildTree(t, forged)
		newRoot, _ := Root(ft.src, 40)
		proof, _ := ConsistencyProof(ft.src, 21, 40)
		if err := VerifyConsistency(21, 40, old, newRoot, proof); !errors.Is(err, ErrProof) {
			t.Fatalf("rewriting entry %d went unnoticed: %v", rewritten, err)
		}
	}
	// an append after the checkpoint is fine
	newRoot, _ := Root(tr.src, 40)
	proof, _ := ConsistencyProof(tr.src, 21, 40)
	if err := VerifyConsistency(21, 40, old, newRoot, proof); err != nil {
		t.Fatal(err)
	}
}

func TestResolveFetchesOnceAndFailsOnAMissingNode(t *testing.T) {
	v := loadMerkle(t)
	tr := buildTree(t, inputs(t, v)[:33])
	calls := 0
	fetch := func(_ context.Context, cs []Coord) (map[Coord][]byte, error) {
		calls++
		out := map[Coord][]byte{}
		for _, c := range cs {
			if h, ok := tr[c]; ok {
				out[c] = h
			}
		}
		return out, nil
	}
	var root []byte
	if err := Resolve(context.Background(), fetch, func(src NodeSource) (err error) { root, err = Root(src, 33); return }); err != nil {
		t.Fatal(err)
	}
	want, _ := Root(tr.src, 33)
	if calls != 1 || !bytes.Equal(root, want) {
		t.Fatalf("calls %d root %x", calls, root)
	}
	if err := Resolve(context.Background(), fetch, func(src NodeSource) error { _, err := Root(src, 34); return err }); err == nil {
		t.Fatal("a node beyond the stored tree must be an error")
	}
}

func cloneAll(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i, b := range in {
		out[i] = append([]byte(nil), b...)
	}
	return out
}

// TestMerkleVerifiersRejectMisfitProofs: each structural check in the verifiers, with a proof whose
// hashes line up but whose shape does not fit the claimed sizes (so only that check can refuse it).
func TestMerkleVerifiersRejectMisfitProofs(t *testing.T) {
	v := loadMerkle(t)
	in := inputs(t, v)
	tr := buildTree(t, in)
	root := func(n int64) []byte { r, _ := Root(tr.src, n); return r }
	incl := func(i, n int64) [][]byte { p, _ := InclusionProof(tr.src, i, n); return p }
	cons := func(m, n int64) [][]byte { p, _ := ConsistencyProof(tr.src, m, n); return p }
	l0, l2 := LeafHash(in[0]), LeafHash(in[2])
	junk := LeafHash([]byte("junk"))

	// inclusion: a size-2 proof and root claimed for size 3 (the walk ends with sn != 0)
	if VerifyInclusion(0, 3, l0, incl(0, 2), root(2)) == nil {
		t.Error("inclusion proof of a smaller tree accepted for a larger size")
	}
	// inclusion: one element more than the tree needs, against the root that element produces
	if VerifyInclusion(0, 2, l0, append(incl(0, 2), junk), NodeHash(junk, root(2))) == nil {
		t.Error("over-long inclusion path accepted")
	}
	// inclusion: leaf index equal to the size, with a root built to match
	if VerifyInclusion(2, 2, l2, [][]byte{junk}, NodeHash(l2, junk)) == nil {
		t.Error("leaf index outside the tree accepted")
	}

	// consistency: a 3->4 proof claimed as 3->5 against the size-4 root (the walk ends with sn != 0)
	if VerifyConsistency(3, 5, root(3), root(4), cons(3, 4)) == nil {
		t.Error("consistency proof of a smaller tree accepted for a larger size")
	}
	// consistency: a different size needs a non-empty proof
	if VerifyConsistency(1, 2, root(1), root(2), nil) == nil {
		t.Error("empty consistency proof accepted for different sizes")
	}
	// consistency: an empty proof where the first size is not a power of two (no prepended root)
	if VerifyConsistency(3, 4, root(3), root(4), nil) == nil {
		t.Error("empty consistency proof accepted for sizes 3 and 4")
	}
	// consistency: a first size above the second, with hashes built to match
	if VerifyConsistency(3, 2, root(3), NodeHash(root(3), junk), [][]byte{root(3), junk}) == nil {
		t.Error("first size above the second accepted")
	}
	// consistency: equal sizes take an empty proof
	if VerifyConsistency(5, 5, root(5), root(5), [][]byte{junk}) == nil {
		t.Error("non-empty proof accepted for equal sizes")
	}
	// consistency: trailing data after a complete proof
	if VerifyConsistency(3, 4, root(3), root(4), append(cons(3, 4), junk)) == nil {
		t.Error("consistency proof with trailing data accepted")
	}
	// trailing data with both roots built to absorb it (only the mid-loop size check refuses it)
	if VerifyConsistency(3, 4, NodeHash(junk, root(3)), NodeHash(junk, root(4)), append(cons(3, 4), junk)) == nil {
		t.Error("consistency proof with absorbed trailing data accepted")
	}
}
