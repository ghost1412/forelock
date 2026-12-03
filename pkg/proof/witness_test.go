package proof

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ghost1412/forelock/pkg/hashing"
	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

// TestPhase1ProofStillVerifies checks a bundle produced by the Phase 1
// binary (before witnesses existed) against today's verifier.
func TestPhase1ProofStillVerifies(t *testing.T) {
	art, err := os.ReadFile("testdata/v1-artifact.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ReadFile("testdata/v1.qproof")
	if err != nil {
		t.Fatal(err)
	}
	if b.Version != 1 || len(b.Cosignatures) != 0 {
		t.Fatalf("golden proof is version %d with %d cosignatures", b.Version, len(b.Cosignatures))
	}
	pk, err := pqsig.ReadPublicKeyFile("testdata/v1-log.pub")
	if err != nil {
		t.Fatal(err)
	}
	want := Expect{Type: log.TypeFile, Artifact: log.Artifact{Digests: hashing.SumBytes(art), Size: int64(len(art))}}
	res, err := Verify(b, want, Options{TrustedKey: pk})
	if err != nil {
		t.Fatalf("Phase 1 proof no longer verifies: %v", err)
	}
	if !res.KeyTrusted || res.WitnessQuorum != 0 || res.WitnessedBy != (time.Time{}) {
		t.Errorf("unexpected result %+v", res)
	}
	// A v1 proof can never satisfy a witness quorum.
	w := newWitnessKeys(t, 1)
	if _, err := Verify(b, want, Options{TrustedKey: pk, WitnessKeys: w.pubs, Quorum: 1}); !errors.Is(err, ErrQuorum) {
		t.Errorf("v1 proof with quorum: err %v, want ErrQuorum", err)
	}
}

type witnessKeys struct {
	sks  []*pqsig.PrivateKey
	pubs []*pqsig.PublicKey
}

func newWitnessKeys(t *testing.T, n int) witnessKeys {
	t.Helper()
	var w witnessKeys
	for i := 0; i < n; i++ {
		sk, err := pqsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		w.sks = append(w.sks, sk)
		w.pubs = append(w.pubs, sk.Public())
	}
	return w
}

// witnessed returns a version 2 bundle cosigned by the first k of ws.
func witnessed(t *testing.T, f *fixture, ws witnessKeys, k int) *Bundle {
	t.Helper()
	b := f.bundle(t, 0, true)
	var cs []witness.Cosignature
	for i := 0; i < k; i++ {
		c, err := witness.Sign(ws.sks[i], b.Checkpoint.Checkpoint, b.Checkpoint.Timestamp.Add(time.Duration(i+1)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	b.AttachCosignatures(cs)
	return b
}

func TestQuorumEdgeCases(t *testing.T) {
	f := newFixture(t, 2)
	ws := newWitnessKeys(t, 3)
	want := expectFor(f.entries[0])
	trusted := Options{TrustedKey: f.pk, WitnessKeys: ws.pubs}

	cases := []struct {
		name    string
		signed  int // witnesses that cosigned
		quorum  int
		wantErr error
	}{
		{"K=1 one signed", 1, 1, nil},
		{"K=1 all signed", 3, 1, nil},
		{"K=1 none signed", 0, 1, ErrQuorum},
		{"K=n all signed", 3, 3, nil},
		{"K=n one missing", 2, 3, ErrQuorum},
		{"K=2 exactly", 2, 2, nil},
		{"K>n impossible", 3, 4, ErrQuorumConfig},
		{"K negative", 3, -1, ErrQuorumConfig},
	}
	for _, c := range cases {
		b := witnessed(t, f, ws, c.signed)
		if c.signed == 0 {
			b = f.bundle(t, 0, true)
		}
		o := trusted
		o.Quorum = c.quorum
		res, err := Verify(b, want, o)
		if !errors.Is(err, c.wantErr) || (c.wantErr == nil) != (err == nil) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.wantErr)
			continue
		}
		if err == nil {
			if len(res.Witnesses) < c.quorum || res.WitnessQuorum != c.quorum {
				t.Errorf("%s: result %+v", c.name, res)
			}
			// Witnessed-by is the K-th earliest observation.
			wantBy := b.Checkpoint.Timestamp.Add(time.Duration(c.quorum) * time.Second)
			if !res.WitnessedBy.Equal(wantBy) {
				t.Errorf("%s: WitnessedBy %v, want %v", c.name, res.WitnessedBy, wantBy)
			}
		}
	}

	// No keys at all with a quorum is impossible, never silently satisfied.
	b := witnessed(t, f, ws, 3)
	if _, err := Verify(b, want, Options{TrustedKey: f.pk, Quorum: 1}); !errors.Is(err, ErrQuorumConfig) {
		t.Errorf("quorum without keys: err %v, want ErrQuorumConfig", err)
	}
	// Without a quorum, cosignatures are not evaluated and nothing is reported.
	res, err := Verify(b, want, Options{TrustedKey: f.pk})
	if err != nil || res.WitnessQuorum != 0 || len(res.Witnesses) != 0 {
		t.Errorf("no quorum: %+v, %v", res, err)
	}
}

func TestDuplicateWitnessCountsOnce(t *testing.T) {
	f := newFixture(t, 1)
	ws := newWitnessKeys(t, 3)
	b := witnessed(t, f, ws, 1)
	b.Cosignatures = append(b.Cosignatures, b.Cosignatures[0], b.Cosignatures[0]) // same witness thrice
	o := Options{TrustedKey: f.pk, WitnessKeys: ws.pubs, Quorum: 2}
	if _, err := Verify(b, expectFor(f.entries[0]), o); !errors.Is(err, ErrQuorum) {
		t.Fatalf("one witness three times satisfied quorum 2: %v", err)
	}
	// Listing the same trusted key twice does not raise the quorum ceiling.
	o.WitnessKeys = []*pqsig.PublicKey{ws.pubs[0], ws.pubs[0]}
	if _, err := Verify(b, expectFor(f.entries[0]), o); !errors.Is(err, ErrQuorumConfig) {
		t.Fatalf("duplicate trusted keys: err %v, want ErrQuorumConfig", err)
	}
}

func TestWitnessTamperCases(t *testing.T) {
	f := newFixture(t, 3)
	ws := newWitnessKeys(t, 3)
	rogue := newWitnessKeys(t, 1)
	want := expectFor(f.entries[0])
	o := Options{TrustedKey: f.pk, WitnessKeys: ws.pubs, Quorum: 2}

	good := witnessed(t, f, ws, 2)
	if _, err := Verify(good, want, o); err != nil {
		t.Fatal(err)
	}
	clone := func() *Bundle {
		b := *good
		b.Cosignatures = append([]witness.Cosignature(nil), good.Cosignatures...)
		for i := range b.Cosignatures {
			b.Cosignatures[i].Signature = append([]byte(nil), b.Cosignatures[i].Signature...)
		}
		return &b
	}
	tampers := map[string]func(b *Bundle){
		"flip cosignature byte":  func(b *Bundle) { b.Cosignatures[0].Signature[7] ^= 1 },
		"change witness time":    func(b *Bundle) { b.Cosignatures[1].Timestamp = b.Cosignatures[1].Timestamp.Add(time.Hour) },
		"drop one cosignature":   func(b *Bundle) { b.Cosignatures = b.Cosignatures[:1] },
		"drop all cosignatures":  func(b *Bundle) { b.Cosignatures = nil },
		"swap witness identity":  func(b *Bundle) { b.Cosignatures[0].Witness = b.Cosignatures[1].Witness },
		"relabel to trusted fp":  func(b *Bundle) { b.Cosignatures[0].Witness = ws.pubs[2].Fingerprint() },
		"forged by rogue key":    func(b *Bundle) { b.Cosignatures[0] = rogueCosig(t, rogue, b) },
		"cosig of other size":    func(b *Bundle) { b.Cosignatures[0] = cosigOtherSize(t, ws, b) },
		"truncated signature":    func(b *Bundle) { b.Cosignatures[0].Signature = b.Cosignatures[0].Signature[:50] },
		"checkpoint root change": func(b *Bundle) { b.Checkpoint.RootHash[0] ^= 1 },
	}
	for name, mut := range tampers {
		b := clone()
		mut(b)
		if _, err := Verify(b, want, o); err == nil {
			t.Errorf("%s: tampered bundle verified", name)
		}
	}
	// Dropping a cosignature is fine when the quorum is still met.
	b := witnessed(t, f, ws, 3)
	b.Cosignatures = b.Cosignatures[1:]
	if _, err := Verify(b, want, o); err != nil {
		t.Errorf("2 of 3 should satisfy quorum 2: %v", err)
	}
}

func rogueCosig(t *testing.T, rogue witnessKeys, b *Bundle) witness.Cosignature {
	c, err := witness.Sign(rogue.sks[0], b.Checkpoint.Checkpoint, b.Checkpoint.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func cosigOtherSize(t *testing.T, ws witnessKeys, b *Bundle) witness.Cosignature {
	cp := b.Checkpoint.Checkpoint
	cp.TreeSize++
	c, err := witness.Sign(ws.sks[0], cp, b.Checkpoint.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestVersionRules(t *testing.T) {
	f := newFixture(t, 1)
	ws := newWitnessKeys(t, 1)

	// Unwitnessed bundles stay version 1; attaching cosignatures upgrades.
	b := f.bundle(t, 0, true)
	if b.Version != 1 {
		t.Fatalf("fresh bundle version %d, want 1", b.Version)
	}
	wb := witnessed(t, f, ws, 1)
	if wb.Version != 2 {
		t.Fatalf("witnessed bundle version %d, want 2", wb.Version)
	}
	data, err := wb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Cosignatures) != 1 {
		t.Fatalf("round trip lost cosignatures")
	}
	if _, err := Verify(back, expectFor(f.entries[0]), Options{TrustedKey: f.pk, WitnessKeys: ws.pubs, Quorum: 1}); err != nil {
		t.Fatalf("round-tripped v2 bundle: %v", err)
	}

	// Downgrading a witnessed bundle to version 1 is rejected, not ignored.
	down := strings.Replace(string(data), `"version": 2`, `"version": 1`, 1)
	if _, err := Parse([]byte(down)); !errors.Is(err, ErrFormat) {
		t.Errorf("v1 with cosignatures: err %v, want ErrFormat", err)
	}
	wb.Version = 1
	if _, err := Verify(wb, expectFor(f.entries[0]), Options{TrustedKey: f.pk}); !errors.Is(err, ErrFormat) {
		t.Errorf("Verify of v1 with cosignatures: err %v, want ErrFormat", err)
	}
	// A version 2 bundle with no cosignatures parses and verifies.
	empty := strings.Replace(string(mustMarshal(t, f.bundle(t, 0, true))), `"version": 1`, `"version": 2`, 1)
	eb, err := Parse([]byte(empty))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(eb, expectFor(f.entries[0]), Options{TrustedKey: f.pk}); err != nil {
		t.Error(err)
	}
}

func mustMarshal(t *testing.T, b *Bundle) []byte {
	t.Helper()
	d, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return d
}
