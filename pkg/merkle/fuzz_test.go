package merkle

import (
	"testing"
)

// naiveRoot is RFC 6962 section 2.1 written out directly, as a second opinion
// on Tree.Root.
func naiveRoot(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return EmptyRoot()
	case 1:
		return leaves[0]
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	return NodeHash(naiveRoot(leaves[:k]), naiveRoot(leaves[k:]))
}

// fuzzTree builds a tree of n distinct leaves (n is reduced to 1..64) and
// returns it with its leaves.
func fuzzTree(n uint8) (*Tree, []Hash) {
	count := int(n)%64 + 1
	tree := &Tree{}
	leaves := make([]Hash, count)
	for i := range leaves {
		leaves[i] = LeafHash([]byte{byte(i), byte(count)})
		tree.Append(leaves[i])
	}
	return tree, leaves
}

func flip(h Hash, bit uint8) Hash {
	h[int(bit/8)%len(h)] ^= 1 << (bit % 8)
	return h
}

// Every honest inclusion proof verifies; any change to the leaf, the index,
// the root or one bit of the proof is rejected.
func FuzzInclusion(f *testing.F) {
	f.Add(uint8(7), uint8(3), uint8(7), uint8(1), uint8(0))
	f.Add(uint8(0), uint8(0), uint8(0), uint8(0), uint8(0))
	f.Add(uint8(63), uint8(40), uint8(20), uint8(200), uint8(9))
	f.Fuzz(func(t *testing.T, n, idx, sz, which, bit uint8) {
		tree, leaves := fuzzTree(n)
		size := uint64(sz)%uint64(len(leaves)) + 1
		index := uint64(idx) % size
		root, err := tree.Root(size)
		if err != nil {
			t.Fatal(err)
		}
		if root != naiveRoot(leaves[:size]) {
			t.Fatalf("Root(%d) differs from the RFC 6962 definition", size)
		}
		proof, err := tree.InclusionProof(index, size)
		if err != nil {
			t.Fatal(err)
		}
		leaf := leaves[index]
		if err := VerifyInclusion(leaf, index, size, proof, root); err != nil {
			t.Fatalf("honest proof of %d in %d rejected: %v", index, size, err)
		}
		if VerifyInclusion(flip(leaf, bit), index, size, proof, root) == nil {
			t.Error("a changed leaf verified")
		}
		if VerifyInclusion(leaf, index, size, proof, flip(root, bit)) == nil {
			t.Error("a changed root verified")
		}
		if size > 1 && VerifyInclusion(leaf, (index+1)%size, size, proof, root) == nil {
			t.Error("a wrong index verified")
		}
		// The size is not checked here on purpose: an inclusion proof binds the
		// leaf, its index and the root, and the size only picks which side each
		// hash goes on, so a proof can pass for a neighbouring size too. The
		// size is fixed by the signed checkpoint that carries the root.
		if len(proof) > 0 {
			bad := append([]Hash(nil), proof...)
			k := int(which) % len(bad)
			bad[k] = flip(bad[k], bit)
			if VerifyInclusion(leaf, index, size, bad, root) == nil {
				t.Error("a proof with a changed hash verified")
			}
			if VerifyInclusion(leaf, index, size, proof[:len(proof)-1], root) == nil {
				t.Error("a shortened proof verified")
			}
		}
		if VerifyInclusion(leaf, index, size, append(append([]Hash(nil), proof...), leaf), root) == nil {
			t.Error("a lengthened proof verified")
		}
	})
}

// Every honest consistency proof verifies; changes to it, the sizes or either
// root are rejected.
func FuzzConsistency(f *testing.F) {
	f.Add(uint8(7), uint8(3), uint8(7), uint8(1), uint8(0))
	f.Add(uint8(63), uint8(1), uint8(60), uint8(5), uint8(77))
	f.Fuzz(func(t *testing.T, n, a, b, which, bit uint8) {
		tree, leaves := fuzzTree(n)
		second := uint64(b)%uint64(len(leaves)) + 1
		first := uint64(a)%second + 1
		r1, _ := tree.Root(first)
		r2, _ := tree.Root(second)
		proof, err := tree.ConsistencyProof(first, second)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyConsistency(first, second, r1, r2, proof); err != nil {
			t.Fatalf("honest proof %d..%d rejected: %v", first, second, err)
		}
		if VerifyConsistency(first, second, flip(r1, bit), r2, proof) == nil {
			t.Error("a changed first root verified")
		}
		if VerifyConsistency(first, second, r1, flip(r2, bit), proof) == nil {
			t.Error("a changed second root verified")
		}
		if first != second {
			if VerifyConsistency(first, second, r2, r1, proof) == nil {
				t.Error("swapped roots verified")
			}
			if len(proof) > 0 {
				bad := append([]Hash(nil), proof...)
				k := int(which) % len(bad)
				bad[k] = flip(bad[k], bit)
				if VerifyConsistency(first, second, r1, r2, bad) == nil {
					t.Error("a proof with a changed hash verified")
				}
			}
		}
		// A history that was rewritten: the old root is of different leaves.
		other := &Tree{}
		for i := uint64(0); i < second; i++ {
			other.Append(LeafHash([]byte{byte(i), 0xff}))
		}
		ro, _ := other.Root(first)
		if first != second && VerifyConsistency(first, second, ro, r2, proof) == nil {
			t.Error("a proof verified against a rewritten earlier root")
		}
	})
}
