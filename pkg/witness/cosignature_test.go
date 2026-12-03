package witness

import (
	"testing"
	"time"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

func key(t *testing.T) *pqsig.PrivateKey {
	t.Helper()
	sk, err := pqsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func testCP() log.Checkpoint {
	return log.Checkpoint{Origin: "o/1", TreeSize: 5, RootHash: merkle.LeafHash([]byte("r")), Timestamp: t0}
}

func TestCosignedBytesFormat(t *testing.T) {
	cp := testCP()
	b, err := CosignedBytes(cp.Origin, cp.TreeSize, cp.RootHash, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	want := "forelock-cosignature-v1\no/1\n5\n" + cp.RootHash.String() + "\n2026-06-01T12:01:00Z\n"
	if string(b) != want {
		t.Errorf("canonical bytes:\n%q\nwant\n%q", b, want)
	}
	if _, err := CosignedBytes("bad origin", 1, cp.RootHash, t0); err == nil {
		t.Error("invalid origin accepted")
	}
	if _, err := CosignedBytes("o", 1, cp.RootHash, t0.Add(time.Millisecond)); err == nil {
		t.Error("sub-second timestamp accepted")
	}
}

func TestCosignatureDomainSeparation(t *testing.T) {
	sk := key(t)
	cp := testCP()
	c, err := Sign(sk, cp, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(cp, sk.Public()); err != nil {
		t.Fatal(err)
	}
	// A cosignature is not a checkpoint signature, even with the same key.
	msg, _ := cp.Canonical()
	if sk.Public().Verify(msg, []byte(log.CheckpointContext), c.Signature) {
		t.Error("cosignature verifies as a log checkpoint signature")
	}
	// ... and a checkpoint signature is not a cosignature.
	sc, _ := log.SignCheckpoint(sk, cp)
	forged := Cosignature{Witness: sk.Public().Fingerprint(), Timestamp: cp.Timestamp, Signature: sc.Signature}
	if forged.Verify(cp, sk.Public()) == nil {
		t.Error("checkpoint signature accepted as cosignature")
	}
}

func TestCosignatureTamper(t *testing.T) {
	sk, other := key(t), key(t)
	cp := testCP()
	c, _ := Sign(sk, cp, t0)

	mutations := map[string]func(Cosignature, log.Checkpoint) (Cosignature, log.Checkpoint){
		"flip signature": func(c Cosignature, cp log.Checkpoint) (Cosignature, log.Checkpoint) {
			c.Signature = append([]byte(nil), c.Signature...)
			c.Signature[3] ^= 1
			return c, cp
		},
		"change time": func(c Cosignature, cp log.Checkpoint) (Cosignature, log.Checkpoint) {
			c.Timestamp = c.Timestamp.Add(time.Second)
			return c, cp
		},
		"change size": func(c Cosignature, cp log.Checkpoint) (Cosignature, log.Checkpoint) { cp.TreeSize++; return c, cp },
		"change root": func(c Cosignature, cp log.Checkpoint) (Cosignature, log.Checkpoint) {
			cp.RootHash[0] ^= 1
			return c, cp
		},
		"change origin": func(c Cosignature, cp log.Checkpoint) (Cosignature, log.Checkpoint) { cp.Origin = "o/2"; return c, cp },
		"truncate sig": func(c Cosignature, cp log.Checkpoint) (Cosignature, log.Checkpoint) {
			c.Signature = c.Signature[:100]
			return c, cp
		},
		"claim wrong key": func(c Cosignature, cp log.Checkpoint) (Cosignature, log.Checkpoint) {
			c.Witness = other.Public().Fingerprint()
			return c, cp
		},
	}
	for name, mut := range mutations {
		c2, cp2 := mut(c, cp)
		if err := c2.Verify(cp2, sk.Public()); err == nil {
			t.Errorf("%s: tampered cosignature verified", name)
		}
	}
	if err := c.Verify(cp, other.Public()); err == nil {
		t.Error("verified under the wrong key")
	}
	// The log's checkpoint timestamp is intentionally not covered.
	cp3 := cp
	cp3.Timestamp = cp.Timestamp.Add(time.Hour)
	if err := c.Verify(cp3, sk.Public()); err != nil {
		t.Errorf("cosignature should not depend on the log timestamp: %v", err)
	}
}

func TestCountDistinctAndTrusted(t *testing.T) {
	cp := testCP()
	a, b, c, rogue := key(t), key(t), key(t), key(t)
	sign := func(sk *pqsig.PrivateKey, at time.Duration) Cosignature {
		cs, err := Sign(sk, cp, t0.Add(at))
		if err != nil {
			t.Fatal(err)
		}
		return cs
	}
	pubs := []*pqsig.PublicKey{a.Public(), b.Public(), c.Public()}

	// Duplicates of one witness count once, with its earliest time.
	cosigs := []Cosignature{sign(a, 5*time.Second), sign(a, 1*time.Second), sign(a, 9*time.Second)}
	tl := Count(cp, cosigs, pubs)
	if len(tl.Valid) != 1 || !tl.Valid[0].Timestamp.Equal(t0.Add(time.Second)) {
		t.Fatalf("duplicate witness: %+v", tl.Valid)
	}
	if len(tl.Ignored) != 2 {
		t.Errorf("want 2 ignored duplicates, got %v", tl.Ignored)
	}

	// Unknown witness and forged signature do not count.
	forged := sign(b, 0)
	forged.Signature = append([]byte(nil), forged.Signature...)
	forged.Signature[0] ^= 1
	tl = Count(cp, []Cosignature{sign(rogue, 0), forged, sign(c, 3*time.Second)}, pubs)
	if len(tl.Valid) != 1 || tl.Valid[0].Witness != c.Public().Fingerprint() {
		t.Fatalf("rogue/forged counted: %+v", tl.Valid)
	}
	if len(tl.Ignored) != 2 {
		t.Errorf("ignored = %v", tl.Ignored)
	}

	// A cosignature relabelled with another trusted witness's fingerprint
	// must not count for that witness.
	relabel := sign(rogue, 0)
	relabel.Witness = a.Public().Fingerprint()
	if tl := Count(cp, []Cosignature{relabel}, pubs); len(tl.Valid) != 0 {
		t.Errorf("relabelled cosignature counted: %+v", tl.Valid)
	}

	// Two copies of the same trusted key are one witness.
	tl = Count(cp, []Cosignature{sign(a, 0)}, []*pqsig.PublicKey{a.Public(), a.Public()})
	if len(tl.Valid) != 1 || DistinctKeys([]*pqsig.PublicKey{a.Public(), a.Public()}) != 1 {
		t.Error("duplicate trusted keys not collapsed")
	}

	// Quorum time is the k-th earliest observation.
	tl = Count(cp, []Cosignature{sign(c, 30*time.Second), sign(a, 10*time.Second), sign(b, 20*time.Second)}, pubs)
	for k, want := range map[int]time.Duration{1: 10 * time.Second, 2: 20 * time.Second, 3: 30 * time.Second} {
		got, ok := tl.QuorumTime(k)
		if !ok || !got.Equal(t0.Add(want)) {
			t.Errorf("QuorumTime(%d) = %v, %v", k, got, ok)
		}
	}
	if _, ok := tl.QuorumTime(4); ok {
		t.Error("QuorumTime(4) with 3 witnesses must fail")
	}
	if _, ok := tl.QuorumTime(0); ok {
		t.Error("QuorumTime(0) must fail")
	}
	// Cosignatures for a different checkpoint do not count.
	other := cp
	other.TreeSize++
	if tl := Count(other, []Cosignature{sign(a, 0)}, pubs); len(tl.Valid) != 0 {
		t.Error("cosignature of another checkpoint counted")
	}
}
