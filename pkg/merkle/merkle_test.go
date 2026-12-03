package merkle

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

// refMTH is a literal transcription of the RFC 6962 section 2.1 definition
// over raw leaf data, deliberately independent of Tree's cached levels.
func refMTH(d [][]byte) Hash {
	switch len(d) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return LeafHash(d[0])
	}
	k := 1
	for k*2 < len(d) {
		k *= 2
	}
	return NodeHash(refMTH(d[:k]), refMTH(d[k:]))
}

func refPath(m int, d [][]byte) []Hash {
	if len(d) == 1 {
		return nil
	}
	k := 1
	for k*2 < len(d) {
		k *= 2
	}
	if m < k {
		return append(refPath(m, d[:k]), refMTH(d[k:]))
	}
	return append(refPath(m-k, d[k:]), refMTH(d[:k]))
}

func refSubproof(m int, d [][]byte, b bool) []Hash {
	if m == len(d) {
		if b {
			return nil
		}
		return []Hash{refMTH(d)}
	}
	k := 1
	for k*2 < len(d) {
		k *= 2
	}
	if m <= k {
		return append(refSubproof(m, d[:k], b), refMTH(d[k:]))
	}
	return append(refSubproof(m-k, d[k:], false), refMTH(d[:k]))
}

func testData(n int) [][]byte {
	d := make([][]byte, n)
	for i := range d {
		d[i] = []byte(fmt.Sprintf("leaf-%d", i))
	}
	return d
}

func buildTree(d [][]byte) *Tree {
	t := &Tree{}
	for _, x := range d {
		t.Append(LeafHash(x))
	}
	return t
}

func equalHashes(a, b []Hash) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestRFC6962Vectors checks roots of the well-known Certificate Transparency
// reference tree (leaves "", 00, 10, 2021, ...).
func TestRFC6962Vectors(t *testing.T) {
	leaves := [][]byte{
		{},
		{0x00},
		{0x10},
		{0x20, 0x21},
		{0x30, 0x31},
		{0x40, 0x41, 0x42, 0x43},
		{0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57},
		{0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f},
	}
	roots := []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	}
	tree := buildTree(leaves)
	for i, want := range roots {
		got, err := tree.Root(uint64(i + 1))
		if err != nil {
			t.Fatal(err)
		}
		if got.String() != want {
			t.Errorf("root of %d leaves = %s, want %s", i+1, got, want)
		}
	}
	if EmptyRoot().String() != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Error("wrong empty root")
	}
}

func TestRootsMatchReference(t *testing.T) {
	const max = 70
	d := testData(max)
	tree := buildTree(d)
	for n := 0; n <= max; n++ {
		got, err := tree.Root(uint64(n))
		if err != nil {
			t.Fatal(err)
		}
		if want := refMTH(d[:n]); got != want {
			t.Fatalf("root(%d) = %s, want %s", n, got, want)
		}
	}
}

func TestInclusionProofsAllSizes(t *testing.T) {
	const max = 66
	d := testData(max)
	tree := buildTree(d)
	for n := 1; n <= max; n++ {
		root := refMTH(d[:n])
		for i := 0; i < n; i++ {
			proof, err := tree.InclusionProof(uint64(i), uint64(n))
			if err != nil {
				t.Fatal(err)
			}
			if !equalHashes(proof, refPath(i, d[:n])) {
				t.Fatalf("proof(%d,%d) differs from reference", i, n)
			}
			leaf := LeafHash(d[i])
			if err := VerifyInclusion(leaf, uint64(i), uint64(n), proof, root); err != nil {
				t.Fatalf("verify(%d,%d): %v", i, n, err)
			}
			// Negative checks.
			if VerifyInclusion(leaf, uint64(i), uint64(n), proof, NodeHash(root, root)) == nil {
				t.Fatalf("wrong root accepted (%d,%d)", i, n)
			}
			if VerifyInclusion(LeafHash([]byte("x")), uint64(i), uint64(n), proof, root) == nil {
				t.Fatalf("wrong leaf accepted (%d,%d)", i, n)
			}
			if n > 1 {
				if VerifyInclusion(leaf, uint64((i+1)%n), uint64(n), proof, root) == nil {
					t.Fatalf("wrong index accepted (%d,%d)", i, n)
				}
				if VerifyInclusion(leaf, uint64(i), uint64(n), proof[:len(proof)-1], root) == nil {
					t.Fatalf("short proof accepted (%d,%d)", i, n)
				}
			}
			if VerifyInclusion(leaf, uint64(i), uint64(n), append(append([]Hash{}, proof...), leaf), root) == nil {
				t.Fatalf("long proof accepted (%d,%d)", i, n)
			}
		}
	}
}

func TestConsistencyProofsAllSizePairs(t *testing.T) {
	const max = 66
	d := testData(max)
	tree := buildTree(d)
	for second := 1; second <= max; second++ {
		secondRoot := refMTH(d[:second])
		for first := 1; first <= second; first++ {
			firstRoot := refMTH(d[:first])
			proof, err := tree.ConsistencyProof(uint64(first), uint64(second))
			if err != nil {
				t.Fatal(err)
			}
			if !equalHashes(proof, refSubproof(first, d[:second], true)) {
				t.Fatalf("consistency(%d,%d) differs from reference", first, second)
			}
			if err := VerifyConsistency(uint64(first), uint64(second), firstRoot, secondRoot, proof); err != nil {
				t.Fatalf("verify consistency(%d,%d): %v", first, second, err)
			}
			bad := NodeHash(firstRoot, firstRoot)
			if VerifyConsistency(uint64(first), uint64(second), bad, secondRoot, proof) == nil {
				t.Fatalf("wrong first root accepted (%d,%d)", first, second)
			}
			if VerifyConsistency(uint64(first), uint64(second), firstRoot, bad, proof) == nil {
				t.Fatalf("wrong second root accepted (%d,%d)", first, second)
			}
			if len(proof) > 0 {
				if VerifyConsistency(uint64(first), uint64(second), firstRoot, secondRoot, proof[1:]) == nil {
					t.Fatalf("truncated proof accepted (%d,%d)", first, second)
				}
				tampered := append([]Hash{}, proof...)
				tampered[len(tampered)-1][0] ^= 1
				if VerifyConsistency(uint64(first), uint64(second), firstRoot, secondRoot, tampered) == nil {
					t.Fatalf("tampered proof accepted (%d,%d)", first, second)
				}
			}
		}
	}
}

func TestConsistencyDetectsRewrittenHistory(t *testing.T) {
	d := testData(20)
	honest := buildTree(d)
	forged := append([][]byte{}, d...)
	forged[3] = []byte("rewritten")
	fork := buildTree(forged)

	oldRoot, _ := honest.Root(10)
	newRoot, _ := fork.Root(20)
	proof, _ := fork.ConsistencyProof(10, 20)
	if VerifyConsistency(10, 20, oldRoot, newRoot, proof) == nil {
		t.Fatal("a log that rewrote entry 3 passed the consistency check")
	}
}

func TestArgumentErrors(t *testing.T) {
	tree := buildTree(testData(5))
	if _, err := tree.Root(6); err == nil {
		t.Error("Root beyond size should fail")
	}
	if _, err := tree.InclusionProof(5, 5); err == nil {
		t.Error("index == size should fail")
	}
	if _, err := tree.InclusionProof(0, 6); err == nil {
		t.Error("size beyond tree should fail")
	}
	if _, err := tree.ConsistencyProof(0, 5); err == nil {
		t.Error("first == 0 should fail")
	}
	if _, err := tree.ConsistencyProof(4, 3); err == nil {
		t.Error("first > second should fail")
	}
	if _, err := tree.ConsistencyProof(1, 6); err == nil {
		t.Error("second beyond tree should fail")
	}
	if _, err := tree.LeafHashAt(5); err == nil {
		t.Error("LeafHashAt out of range should fail")
	}
	var h Hash
	if err := VerifyInclusion(h, 3, 3, nil, h); err == nil {
		t.Error("VerifyInclusion index>=size should fail")
	}
	if err := VerifyConsistency(0, 3, h, h, nil); err == nil {
		t.Error("VerifyConsistency first==0 should fail")
	}
	if err := VerifyConsistency(3, 3, h, h, []Hash{h}); err == nil {
		t.Error("equal sizes with a proof should fail")
	}
}

func TestHashText(t *testing.T) {
	h := LeafHash([]byte("x"))
	b, err := h.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	var back Hash
	if err := back.UnmarshalText(b); err != nil || back != h {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{"", "zz", h.String()[:62], h.String() + "00"} {
		if _, err := ParseHash(bad); err == nil {
			t.Errorf("ParseHash(%q) should fail", bad)
		}
	}
}
