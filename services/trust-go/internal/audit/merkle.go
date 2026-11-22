package audit

// Merkle tree over the audit log (contracts/delegation.md section 9, ADR D26).
//
// The tree follows RFC 6962 section 2.1 and RFC 9162 section 2.1: a leaf hash is
// SHA-256(0x00 || leaf input), an interior node is SHA-256(0x01 || left || right), and a tree of n
// leaves splits at the largest power of two below n. The leaf input of entry seq is that entry's
// entry_hash, which already commits to every earlier entry through prev_hash, so proving one entry
// included also proves the whole chain before it.
//
// Storage keeps only complete, aligned subtrees: node (level, index) covers leaves
// [index*2^level, (index+1)*2^level). Such a node never changes once its last leaf is appended,
// so any root or proof over any tree size is computed from O(log n) stored nodes.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"
)

// Coord names a complete aligned subtree.
type Coord struct {
	Level uint8
	Index int64
}

// NodeSource returns the hash of a complete aligned subtree.
type NodeSource func(Coord) ([]byte, error)

// ErrProof is returned when an inclusion or consistency proof does not verify.
var ErrProof = errors.New("merkle proof invalid")

// EmptyRoot is the root of the empty tree, SHA-256 of the empty string.
var EmptyRoot = func() []byte { h := sha256.Sum256(nil); return h[:] }()

// LeafHash is SHA-256(0x00 || entry_hash).
func LeafHash(entryHash []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(entryHash)
	return h.Sum(nil)
}

// NodeHash is SHA-256(0x01 || left || right).
func NodeHash(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// split is the largest power of two strictly below n (n >= 2).
func split(n int64) int64 { return int64(1) << (bits.Len64(uint64(n-1)) - 1) }

func isPow2(n int64) bool { return n > 0 && n&(n-1) == 0 }

// subtree is MTH(D[start:start+n]); start is a multiple of the largest power of two <= n, as it
// always is inside the RFC 6962 recursion.
func subtree(src NodeSource, start, n int64) ([]byte, error) {
	if isPow2(n) {
		level := uint8(bits.TrailingZeros64(uint64(n)))
		return src(Coord{level, start >> level})
	}
	k := split(n)
	l, err := subtree(src, start, k)
	if err != nil {
		return nil, err
	}
	r, err := subtree(src, start+k, n-k)
	if err != nil {
		return nil, err
	}
	return NodeHash(l, r), nil
}

// Root is the tree head of the first n leaves.
func Root(src NodeSource, n int64) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("tree size %d", n)
	}
	if n == 0 {
		return EmptyRoot, nil
	}
	return subtree(src, 0, n)
}

// InclusionProof is the audit path of leaf index in the tree of size n (RFC 6962 2.1.1).
func InclusionProof(src NodeSource, index, n int64) ([][]byte, error) {
	if index < 0 || index >= n {
		return nil, fmt.Errorf("leaf %d outside tree of size %d", index, n)
	}
	var path func(m, start, n int64) ([][]byte, error)
	path = func(m, start, n int64) ([][]byte, error) {
		if n == 1 {
			return nil, nil
		}
		k := split(n)
		if m < k {
			p, err := path(m, start, k)
			if err != nil {
				return nil, err
			}
			h, err := subtree(src, start+k, n-k)
			return append(p, h), err
		}
		p, err := path(m-k, start+k, n-k)
		if err != nil {
			return nil, err
		}
		h, err := subtree(src, start, k)
		return append(p, h), err
	}
	return path(index, 0, n)
}

// ConsistencyProof proves the tree of size m is a prefix of the tree of size n (RFC 6962 2.1.2).
func ConsistencyProof(src NodeSource, m, n int64) ([][]byte, error) {
	if m < 1 || m > n {
		return nil, fmt.Errorf("consistency from %d to %d", m, n)
	}
	var sub func(m, start, n int64, whole bool) ([][]byte, error)
	sub = func(m, start, n int64, whole bool) ([][]byte, error) {
		if m == n {
			if whole {
				return nil, nil
			}
			h, err := subtree(src, start, n)
			return [][]byte{h}, err
		}
		k := split(n)
		if m <= k {
			p, err := sub(m, start, k, whole)
			if err != nil {
				return nil, err
			}
			h, err := subtree(src, start+k, n-k)
			return append(p, h), err
		}
		p, err := sub(m-k, start+k, n-k, false)
		if err != nil {
			return nil, err
		}
		h, err := subtree(src, start, k)
		return append(p, h), err
	}
	return sub(m, 0, n, true)
}

// VerifyInclusion checks an audit path (RFC 9162 2.1.3.2).
func VerifyInclusion(index, n int64, leaf []byte, path [][]byte, root []byte) error {
	if index < 0 || index >= n {
		return fmt.Errorf("%w: leaf %d outside tree of size %d", ErrProof, index, n)
	}
	fn, sn := uint64(index), uint64(n-1)
	r := leaf
	for _, p := range path {
		if sn == 0 {
			return fmt.Errorf("%w: path too long", ErrProof)
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || !equal(r, root) {
		return fmt.Errorf("%w: root mismatch", ErrProof)
	}
	return nil
}

// VerifyConsistency checks that root2 (size n) extends root1 (size m) (RFC 9162 2.1.4.2).
func VerifyConsistency(m, n int64, root1, root2 []byte, proof [][]byte) error {
	switch {
	case m < 1 || m > n:
		return fmt.Errorf("%w: sizes %d and %d", ErrProof, m, n)
	case m == n:
		if len(proof) != 0 || !equal(root1, root2) {
			return fmt.Errorf("%w: equal sizes need equal roots and an empty proof", ErrProof)
		}
		return nil
	case len(proof) == 0:
		return fmt.Errorf("%w: empty proof", ErrProof)
	}
	if isPow2(m) {
		proof = append([][]byte{root1}, proof...)
	}
	fn, sn := uint64(m-1), uint64(n-1)
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return fmt.Errorf("%w: proof too long", ErrProof)
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || !equal(fr, root1) || !equal(sr, root2) {
		return fmt.Errorf("%w: roots do not match", ErrProof)
	}
	return nil
}

// AppendNodes returns the nodes completed by appending leaf index i with the given leaf hash, in
// order from level 0 up; left reads an already stored node.
func AppendNodes(i int64, leaf []byte, left NodeSource) (map[Coord][]byte, error) {
	out := map[Coord][]byte{{0, i}: leaf}
	h := leaf
	for level := uint8(0); (i+1)%(int64(1)<<(level+1)) == 0; level++ {
		l, err := left(Coord{level, (i >> level) - 1})
		if err != nil {
			return nil, err
		}
		h = NodeHash(l, h)
		out[Coord{level + 1, i >> (level + 1)}] = h
	}
	return out, nil
}

// Fetch reads a set of stored nodes.
type Fetch func(ctx context.Context, coords []Coord) (map[Coord][]byte, error)

// Resolve runs fn twice: first with a recording source to learn which nodes it reads, then, after
// one batched fetch, with the real hashes. fn must be deterministic in what it reads.
func Resolve(ctx context.Context, fetch Fetch, fn func(NodeSource) error) error {
	seen := map[Coord]bool{}
	var coords []Coord
	_ = fn(func(c Coord) ([]byte, error) {
		if !seen[c] {
			seen[c] = true
			coords = append(coords, c)
		}
		return make([]byte, sha256.Size), nil
	})
	nodes, err := fetch(ctx, coords)
	if err != nil {
		return err
	}
	return fn(func(c Coord) ([]byte, error) {
		h, ok := nodes[c]
		if !ok {
			return nil, fmt.Errorf("merkle node %d/%d missing", c.Level, c.Index)
		}
		return h, nil
	})
}

func equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}
