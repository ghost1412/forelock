// Package merkle implements the append-only Merkle tree of RFC 6962 (as
// restated in RFC 9162), using SHA-256.
//
//	leaf hash:  SHA-256(0x00 || data)
//	node hash:  SHA-256(0x01 || left || right)
//	empty tree: SHA-256("")
//
// A tree of n > 1 leaves splits at k, the largest power of two smaller than
// n; the left child covers the first k leaves, the right child the rest.
// Inclusion and consistency proofs follow RFC 6962 section 2.1 and the
// verification algorithms of RFC 9162 sections 2.1.3.2 and 2.1.4.2.
package merkle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
)

// Size is the byte length of a Hash.
const Size = sha256.Size

// Hash is a SHA-256 tree hash.
type Hash [Size]byte

// String returns the lowercase hex form of h.
func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// MarshalText implements encoding.TextMarshaler (hex), so Hash values appear
// as hex strings in JSON.
func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (h *Hash) UnmarshalText(text []byte) error {
	p, err := ParseHash(string(text))
	if err != nil {
		return err
	}
	*h = p
	return nil
}

// ParseHash parses a 64-character hex string.
func ParseHash(s string) (Hash, error) {
	var h Hash
	if len(s) != 2*Size {
		return h, fmt.Errorf("hash must be %d hex characters, got %d", 2*Size, len(s))
	}
	if _, err := hex.Decode(h[:], []byte(s)); err != nil {
		return h, fmt.Errorf("invalid hash: %w", err)
	}
	return h, nil
}

// EmptyRoot returns the root hash of the empty tree.
func EmptyRoot() Hash { return sha256.Sum256(nil) }

// LeafHash returns the RFC 6962 hash of a leaf's data.
func LeafHash(data []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	var out Hash
	h.Sum(out[:0])
	return out
}

// NodeHash returns the RFC 6962 hash of an interior node.
func NodeHash(left, right Hash) Hash {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

// Tree is an in-memory append-only Merkle tree. It stores every complete
// subtree hash, so roots and proofs cost O(log n) hash lookups. A Tree is not
// safe for concurrent use.
type Tree struct {
	// levels[h][i] is the hash of the complete subtree of 2^h leaves that
	// starts at leaf i<<h. levels[0] holds the leaf hashes.
	levels [][]Hash
}

// Size returns the number of leaves.
func (t *Tree) Size() uint64 {
	if len(t.levels) == 0 {
		return 0
	}
	return uint64(len(t.levels[0]))
}

// Append adds an already-hashed leaf (see LeafHash) and returns its index.
func (t *Tree) Append(leaf Hash) uint64 {
	if len(t.levels) == 0 {
		t.levels = append(t.levels, nil)
	}
	index := uint64(len(t.levels[0]))
	t.levels[0] = append(t.levels[0], leaf)
	// Whenever a level gains an even number of nodes, the last two form a
	// new complete subtree one level up.
	for h := 0; len(t.levels[h])%2 == 0; h++ {
		if h+1 == len(t.levels) {
			t.levels = append(t.levels, nil)
		}
		n := len(t.levels[h])
		t.levels[h+1] = append(t.levels[h+1], NodeHash(t.levels[h][n-2], t.levels[h][n-1]))
	}
	return index
}

// LeafHashAt returns the hash of leaf i.
func (t *Tree) LeafHashAt(i uint64) (Hash, error) {
	if i >= t.Size() {
		return Hash{}, fmt.Errorf("leaf index %d out of range (size %d)", i, t.Size())
	}
	return t.levels[0][i], nil
}

// Root returns the root hash of the tree as it was when it had size leaves.
func (t *Tree) Root(size uint64) (Hash, error) {
	if size > t.Size() {
		return Hash{}, fmt.Errorf("tree size %d exceeds current size %d", size, t.Size())
	}
	if size == 0 {
		return EmptyRoot(), nil
	}
	return t.mth(0, size), nil
}

// InclusionProof returns the audit path for leaf index in the tree of the
// given size (RFC 6962 section 2.1.1).
func (t *Tree) InclusionProof(index, size uint64) ([]Hash, error) {
	if size > t.Size() {
		return nil, fmt.Errorf("tree size %d exceeds current size %d", size, t.Size())
	}
	if index >= size {
		return nil, fmt.Errorf("leaf index %d out of range for tree size %d", index, size)
	}
	return t.path(index, 0, size), nil
}

// ConsistencyProof returns the proof that the tree of size first is a prefix
// of the tree of size second (RFC 6962 section 2.1.2). It requires
// 0 < first <= second; for first == second the proof is empty.
func (t *Tree) ConsistencyProof(first, second uint64) ([]Hash, error) {
	if second > t.Size() {
		return nil, fmt.Errorf("tree size %d exceeds current size %d", second, t.Size())
	}
	if first == 0 || first > second {
		return nil, fmt.Errorf("invalid consistency range %d..%d", first, second)
	}
	return t.subproof(first, 0, second, true), nil
}

// mth is the RFC 6962 Merkle Tree Hash of the n leaves starting at leaf start.
// Callers guarantee that the range lies inside the tree, that n >= 1 and that
// start is a multiple of the smallest power of two >= n (true for every range
// reached through the RFC 6962 recursion), so complete subtrees are cached.
func (t *Tree) mth(start, n uint64) Hash {
	if n&(n-1) == 0 {
		h := bits.TrailingZeros64(n)
		return t.levels[h][start>>h]
	}
	k := splitPoint(n)
	return NodeHash(t.mth(start, k), t.mth(start+k, n-k))
}

// path is PATH(m, D[start:start+n]) of RFC 6962 section 2.1.1.
func (t *Tree) path(m, start, n uint64) []Hash {
	if n == 1 {
		return nil
	}
	k := splitPoint(n)
	if m < k {
		return append(t.path(m, start, k), t.mth(start+k, n-k))
	}
	return append(t.path(m-k, start+k, n-k), t.mth(start, k))
}

// subproof is SUBPROOF(m, D[start:start+n], b) of RFC 6962 section 2.1.2.
func (t *Tree) subproof(m, start, n uint64, complete bool) []Hash {
	if m == n {
		if complete {
			return nil
		}
		return []Hash{t.mth(start, n)}
	}
	k := splitPoint(n)
	if m <= k {
		return append(t.subproof(m, start, k, complete), t.mth(start+k, n-k))
	}
	return append(t.subproof(m-k, start+k, n-k, false), t.mth(start, k))
}

// splitPoint returns the largest power of two strictly smaller than n (n >= 2).
func splitPoint(n uint64) uint64 {
	return 1 << (bits.Len64(n-1) - 1)
}

// Errors returned by the verification functions.
var (
	ErrInvalidProof = errors.New("merkle: proof does not verify")
	ErrBadArguments = errors.New("merkle: invalid index or tree size")
)

// VerifyInclusion checks that leaf is the hash of leaf number index in the
// tree of the given size whose root is root (RFC 9162 section 2.1.3.2).
func VerifyInclusion(leaf Hash, index, size uint64, proof []Hash, root Hash) error {
	if index >= size {
		return fmt.Errorf("%w: leaf index %d, tree size %d", ErrBadArguments, index, size)
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range proof {
		if sn == 0 {
			return fmt.Errorf("%w: proof is too long", ErrInvalidProof)
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return fmt.Errorf("%w: proof is too short", ErrInvalidProof)
	}
	if r != root {
		return fmt.Errorf("%w: computed root does not match", ErrInvalidProof)
	}
	return nil
}

// VerifyConsistency checks that the tree of size first with root firstRoot is
// a prefix of the tree of size second with root secondRoot (RFC 9162 section
// 2.1.4.2). It requires 0 < first <= second.
func VerifyConsistency(first, second uint64, firstRoot, secondRoot Hash, proof []Hash) error {
	if first == 0 || first > second {
		return fmt.Errorf("%w: sizes %d..%d", ErrBadArguments, first, second)
	}
	if first == second {
		if len(proof) != 0 {
			return fmt.Errorf("%w: proof must be empty for equal sizes", ErrInvalidProof)
		}
		if firstRoot != secondRoot {
			return fmt.Errorf("%w: roots differ for equal sizes", ErrInvalidProof)
		}
		return nil
	}
	if len(proof) == 0 {
		return fmt.Errorf("%w: empty proof", ErrInvalidProof)
	}
	// When first is a power of two its root is itself a node of the second
	// tree and the proof omits it; restore it so the loop below is uniform.
	if first&(first-1) == 0 {
		proof = append([]Hash{firstRoot}, proof...)
	}
	fn, sn := first-1, second-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return fmt.Errorf("%w: proof is too long", ErrInvalidProof)
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || fr != firstRoot || sr != secondRoot {
		return fmt.Errorf("%w: roots do not match", ErrInvalidProof)
	}
	return nil
}
