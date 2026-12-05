package log

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghost1412/forelock/internal/testutil"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

const goldenDir = "testdata/dual-log"

// goldenDual loads the last checkpoint of the checked-in dual-signed log
// (created by `forelock log init --dual` and one anchored entry; the private
// keys are not part of the repository) and its two public keys.
func goldenDual(t testing.TB) (SignedCheckpoint, *pqsig.PublicKey, *pqsig.SLHPublicKey) {
	t.Helper()
	pk, err := pqsig.ReadPublicKeyFile(filepath.Join(goldenDir, FilePub))
	if err != nil {
		t.Fatal(err)
	}
	slh, err := pqsig.ReadSLHPublicKeyFile(filepath.Join(goldenDir, FileSLHPub))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(goldenDir, FileCheckpoints))
	if err != nil {
		t.Fatal(err)
	}
	ls := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	var cp SignedCheckpoint
	if err := json.Unmarshal(ls[len(ls)-1], &cp); err != nil {
		t.Fatal(err)
	}
	return cp, pk, slh
}

// copyGoldenLog copies the public part of the golden log into a temp dir.
func copyGoldenLog(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{FileConfig, FilePub, FileSLHPub, FileEntries, FileCheckpoints} {
		data, err := os.ReadFile(filepath.Join(goldenDir, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func newDualLog(t *testing.T) (*Log, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "log")
	if _, _, err := InitDual(dir, "dual-log"); err != nil {
		t.Fatal(err)
	}
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, dir
}

func lines(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.SplitAfter(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
}

func TestDualCheckpointCanonicalGolden(t *testing.T) {
	c := Checkpoint{
		Origin:    "example.org/log",
		TreeSize:  7,
		RootHash:  merkle.LeafHash([]byte("r")),
		Timestamp: time.Date(2026, 12, 3, 14, 38, 5, 0, time.UTC),
	}
	keys := KeyBinding{MLDSA65: strings.Repeat("ab", 32), SLHDSASHAKE: strings.Repeat("cd", 32)}
	got, err := c.CanonicalDual(keys)
	if err != nil {
		t.Fatal(err)
	}
	want := "forelock-checkpoint-v2\nexample.org/log\n7\n" + c.RootHash.String() + "\n2026-12-03T14:38:05Z\n" +
		"key-ml-dsa-65: " + keys.MLDSA65 + "\nkey-slh-dsa-shake-128s: " + keys.SLHDSASHAKE + "\n"
	if string(got) != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	// The single-signature form is unchanged and differs.
	v1, _ := c.Canonical()
	if bytes.Equal(v1, got) || !strings.HasPrefix(string(v1), "forelock-checkpoint-v1\n") {
		t.Error("version 1 canonical form changed")
	}
	// Context strings are exactly as documented.
	if DualMLDSAContext != "forelock-checkpoint-v2/ml-dsa-65" || len(DualMLDSAContext) != 32 {
		t.Errorf("ML-DSA context %q (%d bytes)", DualMLDSAContext, len(DualMLDSAContext))
	}
	if DualSLHContext != "forelock-checkpoint-v2/slh-dsa-shake-128s" || len(DualSLHContext) != 41 {
		t.Errorf("SLH-DSA context %q (%d bytes)", DualSLHContext, len(DualSLHContext))
	}
	for name, k := range map[string]KeyBinding{
		"short ml":       {MLDSA65: "ab", SLHDSASHAKE: keys.SLHDSASHAKE},
		"upper-case slh": {MLDSA65: keys.MLDSA65, SLHDSASHAKE: strings.ToUpper(keys.SLHDSASHAKE)},
		"newline":        {MLDSA65: keys.MLDSA65, SLHDSASHAKE: keys.SLHDSASHAKE[:63] + "\n"},
		"empty":          {},
	} {
		if _, err := c.CanonicalDual(k); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestDualSignedCheckpointTamper(t *testing.T) {
	sc, pkML, pkSLH := goldenDual(t)
	if !sc.IsDual() || len(sc.SLHSignature) != pqsig.SLHSignatureSize {
		t.Fatal("not dual-signed")
	}
	if err := sc.Verify(pkML); err != nil {
		t.Fatal(err)
	}
	if err := sc.VerifySLH(pkSLH); err != nil {
		t.Fatal(err)
	}

	// The checkpoint survives a JSON round trip, with both signatures.
	raw, _ := json.Marshal(sc)
	var rt SignedCheckpoint
	if err := json.Unmarshal(raw, &rt); err != nil {
		t.Fatal(err)
	}
	if rt.Verify(pkML) != nil || rt.VerifySLH(pkSLH) != nil {
		t.Fatal("round trip broke the checkpoint")
	}

	// Every signed field breaks both signatures.
	clone := func() SignedCheckpoint {
		var x SignedCheckpoint
		_ = json.Unmarshal(raw, &x)
		return x
	}
	mutations := map[string]func(*SignedCheckpoint){
		"origin":    func(x *SignedCheckpoint) { x.Origin += "x" },
		"tree size": func(x *SignedCheckpoint) { x.TreeSize++ },
		"root":      func(x *SignedCheckpoint) { x.RootHash[5] ^= 1 },
		"timestamp": func(x *SignedCheckpoint) { x.Timestamp = x.Timestamp.Add(time.Second) },
		"binding ml-dsa fingerprint": func(x *SignedCheckpoint) {
			x.KeyBinding.MLDSA65 = strings.Repeat("0", 64)
		},
		"binding slh fingerprint": func(x *SignedCheckpoint) {
			x.KeyBinding.SLHDSASHAKE = strings.Repeat("0", 64)
		},
	}
	for name, mutate := range mutations {
		x := clone()
		mutate(&x)
		if x.Verify(pkML) == nil {
			t.Errorf("%s: ML-DSA signature still verifies", name)
		}
		if x.VerifySLH(pkSLH) == nil {
			t.Errorf("%s: SLH-DSA signature still verifies", name)
		}
	}
	// Flipping one byte of either signature breaks exactly that signature.
	for _, off := range []int{0, 100, 3308} {
		x := clone()
		x.Signature[off] ^= 1
		if x.Verify(pkML) == nil || x.VerifySLH(pkSLH) != nil {
			t.Errorf("ML-DSA signature flip at %d should break only the ML-DSA check", off)
		}
	}
	for _, off := range []int{0, 100, 7855} {
		x := clone()
		x.SLHSignature[off] ^= 1
		if x.Verify(pkML) != nil || x.VerifySLH(pkSLH) == nil {
			t.Errorf("SLH-DSA signature flip at %d should break only the SLH-DSA check", off)
		}
	}
	// Stripping the binding and the SLH signature does not leave a valid
	// single-signed checkpoint: the ML-DSA signature covered the dual bytes.
	x := clone()
	x.KeyBinding, x.SLHSignature = nil, nil
	if x.Verify(pkML) == nil {
		t.Error("downgraded (stripped) checkpoint verifies as single-signed")
	}
	// An SLH signature without a binding is malformed.
	x = clone()
	x.KeyBinding = nil
	if x.Verify(pkML) == nil || x.VerifySLH(pkSLH) == nil {
		t.Error("SLH signature without key binding accepted")
	}
	// Binding present but SLH signature dropped: ML-DSA still checks, SLH fails.
	x = clone()
	x.SLHSignature = nil
	if x.Verify(pkML) != nil {
		t.Error("ML-DSA signature should still verify without the SLH signature")
	}
	if err := x.VerifySLH(pkSLH); err == nil || !strings.Contains(err.Error(), "no SLH-DSA signature") {
		t.Errorf("dropped SLH signature: %v", err)
	}
	// A single-signed checkpoint is not dual.
	sk, _ := pqsig.GenerateKey()
	single, _ := SignCheckpoint(sk, sc.Checkpoint)
	if err := single.VerifySLH(pkSLH); err == nil {
		t.Error("single-signed checkpoint passed VerifySLH")
	}
	// ... and cannot pose as one: its signature is over the version 1 bytes.
	posing := single
	posing.KeyBinding = &KeyBinding{MLDSA65: sk.Public().Fingerprint(), SLHDSASHAKE: pkSLH.Fingerprint()}
	if posing.Verify(sk.Public()) == nil {
		t.Error("a v1 signature verified as the ML-DSA half of a dual checkpoint")
	}

	// Wrong keys.
	otherML, _ := pqsig.GenerateKey()
	otherSLH, _ := pqsig.GenerateSLHKey()
	if sc.Verify(otherML.Public()) == nil || sc.VerifySLH(otherSLH.Public()) == nil {
		t.Error("verifies under keys the checkpoint does not name")
	}
}

// A checkpoint signed under one key set cannot be replayed under another: the
// signed bytes name both keys.
func TestDualCheckpointReplayUnderOtherKeyPair(t *testing.T) {
	a, skA, slhA := goldenDual(t)
	skB, _ := pqsig.GenerateKey()
	slhB, _ := pqsig.GenerateSLHKey()

	// A's checkpoint presented with B's keys.
	if a.Verify(skB.Public()) == nil || a.VerifySLH(slhB.Public()) == nil {
		t.Error("A's checkpoint verifies under B's keys")
	}
	// Relabelling the binding to name another key set breaks A's signatures.
	for name, kb := range map[string]KeyBinding{
		"(A-ml, B-slh)": {MLDSA65: skA.Fingerprint(), SLHDSASHAKE: slhB.Public().Fingerprint()},
		"(B-ml, A-slh)": {MLDSA65: skB.Public().Fingerprint(), SLHDSASHAKE: slhA.Fingerprint()},
		"(B-ml, B-slh)": {MLDSA65: skB.Public().Fingerprint(), SLHDSASHAKE: slhB.Public().Fingerprint()},
	} {
		x := a
		kbc := kb
		x.KeyBinding = &kbc
		// The ML-DSA half of A cannot be replayed under any binding it did
		// not sign; the SLH half likewise.
		if x.Verify(skA) == nil {
			t.Errorf("%s: A's ML-DSA signature verified under a binding it never covered", name)
		}
		if x.VerifySLH(slhA) == nil {
			t.Errorf("%s: A's SLH-DSA signature verified under a binding it never covered", name)
		}
	}
	// Dual bytes signed under the version 1 context do not count, nor does a
	// version 1 signature stand in for a dual one.
	msg, _ := a.Canonical()
	sk, _ := pqsig.GenerateKey()
	wrongCtx, _ := sk.Sign(msg, []byte(CheckpointContext))
	x := a
	x.Signature = wrongCtx
	x.KeyBinding = &KeyBinding{MLDSA65: sk.Public().Fingerprint(), SLHDSASHAKE: a.KeyBinding.SLHDSASHAKE}
	if x.Verify(sk.Public()) == nil {
		t.Error("dual bytes signed under the v1 context accepted")
	}

	// The attacker's own SLH-DSA signature over bytes that name (A-ml, B-slh)
	// is valid for the SLH half, but the ML-DSA half cannot be replayed.
	testutil.SkipUnderRace(t, "signs with SLH-DSA")
	mix := a
	mix.KeyBinding = &KeyBinding{MLDSA65: skA.Fingerprint(), SLHDSASHAKE: slhB.Public().Fingerprint()}
	nmsg, _ := mix.Canonical()
	mix.SLHSignature, _ = slhB.Sign(nmsg, []byte(DualSLHContext))
	if err := mix.VerifySLH(slhB.Public()); err != nil {
		t.Fatalf("the attacker's own half should verify: %v", err)
	}
	if mix.Verify(skA) == nil {
		t.Error("A's old ML-DSA signature accepted under the attacker's key set")
	}
}

func TestInitDual(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	pk, slhPK, err := InitDual(dir, "dual-log")
	if err != nil {
		t.Fatal(err)
	}
	for name, perm := range map[string]os.FileMode{FileKey: 0o600, FileSLHKey: 0o600, FilePub: 0o644, FileSLHPub: 0o644} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if testutil.PermsEnforced && st.Mode().Perm() != perm {
			t.Errorf("%s has mode %v, want %v", name, st.Mode().Perm(), perm)
		}
	}
	rep, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.DualCheckpoints != 1 || rep.Checkpoints != 1 || rep.SLHKeyFingerprint != slhPK.Fingerprint() || rep.KeyFingerprint != pk.Fingerprint() {
		t.Errorf("report %+v", rep)
	}
	cp := rep.Latest
	if !cp.IsDual() || cp.Origin != "dual-log" || cp.Verify(pk) != nil || cp.VerifySLH(slhPK) != nil {
		t.Error("genesis checkpoint is not validly dual-signed")
	}
	if _, _, err := InitDual(dir, ""); err == nil {
		t.Error("InitDual over an existing log must fail")
	}
	// Opening does not sign anything new: the genesis checkpoint is already dual.
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !l.Dual() {
		t.Fatal("log is not dual")
	}
	ki := l.KeyInfo()
	if ki.SLHFingerprint != slhPK.Fingerprint() || len(ki.SLHPublicKey) != pqsig.SLHPublicKeySize || pqsig.Fingerprint(ki.SLHPublicKey) != ki.SLHFingerprint {
		t.Errorf("bad key info %+v", ki)
	}
	if got := len(lines(t, filepath.Join(dir, FileCheckpoints))); got != 1 {
		t.Errorf("%d checkpoints after Open, want 1", got)
	}
}

func TestDualAppendAndReopen(t *testing.T) {
	testutil.SkipUnderRace(t, "signs several dual checkpoints")
	l, dir := newDualLog(t)
	ki := l.KeyInfo()
	res, err := l.Append([]Entry{fileEntry("a"), fileEntry("b")})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Checkpoint.IsDual() || res.SLHFingerprint != ki.SLHFingerprint {
		t.Error("appended checkpoint is not dual")
	}
	if rep, err := Verify(dir); err != nil || rep.DualCheckpoints != 2 || rep.Checkpoints != 2 {
		t.Errorf("report %+v err %v", rep, err)
	}
	// Reopening keeps signing dual.
	l.Close()
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if _, err := l2.Append([]Entry{fileEntry("c")}); err != nil {
		t.Fatal(err)
	}
	if !l2.Checkpoint().IsDual() {
		t.Error("checkpoint after reopen is not dual")
	}
	if rep, err := Verify(dir); err != nil || rep.DualCheckpoints != 3 {
		t.Errorf("report %+v err %v", rep, err)
	}
}

func TestSingleKeyLogUnchanged(t *testing.T) {
	l, dir := newLog(t)
	if l.Dual() {
		t.Fatal("single-key log reports dual")
	}
	if _, err := l.Append([]Entry{fileEntry("a")}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{FileSLHKey, FileSLHPub} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s created for a single-key log", name)
		}
	}
	raw, _ := json.Marshal(l.Checkpoint())
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if len(m) != 5 {
		t.Errorf("single-key checkpoint JSON has fields %v, want exactly origin, tree_size, root_hash, timestamp, signature", m)
	}
	if ki := l.KeyInfo(); ki.SLHFingerprint != "" || ki.SLHPublicKey != nil {
		t.Error("single-key log reports SLH key info")
	}
	rep, err := Verify(dir)
	if err != nil || rep.SLHKeyFingerprint != "" || rep.DualCheckpoints != 0 {
		t.Errorf("report %+v err %v", rep, err)
	}
	// SLH-DSA verification of a v1 checkpoint is refused.
	_, _, slh := goldenDual(t)
	if l.Checkpoint().VerifySLH(slh) == nil {
		t.Error("v1 checkpoint passed VerifySLH")
	}
}

func TestUpgradeKeepsHistory(t *testing.T) {
	l, dir := newLog(t)
	if _, err := l.Append([]Entry{fileEntry("old1"), fileEntry("old2")}); err != nil {
		t.Fatal(err)
	}
	oldLast := l.Checkpoint()
	l.Close()
	cpPath := filepath.Join(dir, FileCheckpoints)
	before, _ := os.ReadFile(cpPath)
	entriesBefore, _ := os.ReadFile(filepath.Join(dir, FileEntries))

	slhPK, err := Upgrade(dir)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(cpPath)
	if !bytes.HasPrefix(after, before) {
		t.Fatal("upgrade rewrote the existing checkpoints")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, FileEntries)); !bytes.Equal(got, entriesBefore) {
		t.Fatal("upgrade touched the entries")
	}
	added := lines(t, cpPath)
	if len(added) != 3 {
		t.Fatalf("%d checkpoints, want 2 old + 1 new", len(added))
	}
	var upgraded SignedCheckpoint
	if err := json.Unmarshal(added[2], &upgraded); err != nil {
		t.Fatal(err)
	}
	if !upgraded.IsDual() || upgraded.TreeSize != oldLast.TreeSize || upgraded.RootHash != oldLast.RootHash {
		t.Errorf("upgrade checkpoint %+v", upgraded)
	}
	if upgraded.Timestamp.Before(oldLast.Timestamp) {
		t.Error("upgrade checkpoint is older than the last one")
	}
	// The old checkpoints are still plain ML-DSA-only checkpoints.
	for i := 0; i < 2; i++ {
		var cp SignedCheckpoint
		if err := json.Unmarshal(added[i], &cp); err != nil {
			t.Fatal(err)
		}
		if cp.IsDual() || len(cp.SLHSignature) != 0 {
			t.Errorf("checkpoint %d was changed to dual", i)
		}
	}
	rep, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.DualCheckpoints != 1 || rep.Checkpoints != 3 || rep.SLHKeyFingerprint != slhPK.Fingerprint() {
		t.Errorf("report %+v", rep)
	}
	st, _ := os.Stat(filepath.Join(dir, FileSLHKey))
	if testutil.PermsEnforced && st.Mode().Perm() != 0o600 {
		t.Errorf("slh.key mode %v", st.Mode().Perm())
	}
	// Upgrading twice is refused (no signing involved).
	if _, err := Upgrade(dir); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("second upgrade: %v", err)
	}

	// New appends are dual; the pre-upgrade checkpoints stay single.
	testutil.SkipUnderRace(t, "signs another dual checkpoint")
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := l2.Append([]Entry{fileEntry("new")})
	l2.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !res.Checkpoint.IsDual() || res.Checkpoint.VerifySLH(slhPK) != nil {
		t.Error("post-upgrade checkpoint is not validly dual-signed")
	}
	if _, err := Verify(dir); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeRefusals(t *testing.T) {
	// None of these reach the signing step.
	slh, _ := pqsig.GenerateSLHKey()
	l2, dir2 := newLog(t)
	l2.Close() // Upgrade needs the log closed
	if err := pqsig.WriteSLHPublicKeyFile(filepath.Join(dir2, FileSLHPub), slh.Public()); err != nil {
		t.Fatal(err)
	}
	if _, err := Upgrade(dir2); err == nil {
		t.Error("upgrade accepted an orphan slh.pub")
	}
	l3, dir3 := newLog(t)
	l3.Close()
	other, _ := pqsig.GenerateSLHKey()
	_ = pqsig.WriteSLHPrivateKeyFile(filepath.Join(dir3, FileSLHKey), slh)
	_ = pqsig.WriteSLHPublicKeyFile(filepath.Join(dir3, FileSLHPub), other.Public())
	if _, err := Upgrade(dir3); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("mismatched key pair: %v", err)
	}
	if _, err := Open(dir3); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("Open with mismatched key pair: %v", err)
	}
	if _, err := Upgrade(filepath.Join(t.TempDir(), "nolog")); err == nil {
		t.Error("upgrade of a missing log succeeded")
	}
	// A stray slh.key (an upgrade that crashed before its checkpoint) does not
	// break verification of the still single-signed log.
	_, dir4 := newLog(t)
	if err := pqsig.WriteSLHPrivateKeyFile(filepath.Join(dir4, FileSLHKey), slh); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir4); err != nil {
		t.Fatalf("a stray slh.key must not break verification: %v", err)
	}
}

func TestUpgradeResumesAfterInterruption(t *testing.T) {
	testutil.SkipUnderRace(t, "signs a dual checkpoint")
	l, dir := newLog(t)
	l.Close()
	// A crash after the keys were written but before the checkpoint.
	slh, _ := pqsig.GenerateSLHKey()
	if err := pqsig.WriteSLHPrivateKeyFile(filepath.Join(dir, FileSLHKey), slh); err != nil {
		t.Fatal(err)
	}
	pk, err := Upgrade(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !pk.Equal(slh.Public()) {
		t.Error("resume generated a different key instead of reusing the written one")
	}
	if rep, err := Verify(dir); err != nil || rep.DualCheckpoints != 1 {
		t.Errorf("report %+v err %v", rep, err)
	}
}

// Verify catches every way of removing or damaging the second signature in a
// stored log, using the checked-in dual-signed log.
func TestGoldenDualLogVerify(t *testing.T) {
	rep, err := Verify(goldenDir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Checkpoints != 2 || rep.DualCheckpoints != 2 || rep.SLHKeyFingerprint == "" {
		t.Errorf("report %+v", rep)
	}

	edit := func(name string, f func(dir string, cps []SignedCheckpoint) []SignedCheckpoint, wantErr string) {
		t.Helper()
		dir := copyGoldenLog(t)
		var cps []SignedCheckpoint
		for _, l := range lines(t, filepath.Join(dir, FileCheckpoints)) {
			var cp SignedCheckpoint
			if err := json.Unmarshal(l, &cp); err != nil {
				t.Fatal(err)
			}
			cps = append(cps, cp)
		}
		cps = f(dir, cps)
		var out []byte
		for _, cp := range cps {
			line, _ := json.Marshal(cp)
			out = append(append(out, line...), '\n')
		}
		if err := os.WriteFile(filepath.Join(dir, FileCheckpoints), out, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := Verify(dir)
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("%s: Verify returned %v, want an error containing %q", name, err, wantErr)
		}
	}
	last := func(cps []SignedCheckpoint) *SignedCheckpoint { return &cps[len(cps)-1] }

	edit("flipped SLH signature byte", func(_ string, cps []SignedCheckpoint) []SignedCheckpoint {
		last(cps).SLHSignature[3000] ^= 0x80
		return cps
	}, "SLH-DSA signature is invalid")
	edit("SLH signature removed", func(_ string, cps []SignedCheckpoint) []SignedCheckpoint {
		last(cps).SLHSignature = nil
		return cps
	}, "no SLH-DSA signature")
	edit("key binding and SLH signature removed", func(_ string, cps []SignedCheckpoint) []SignedCheckpoint {
		last(cps).KeyBinding, last(cps).SLHSignature = nil, nil
		return cps
	}, "signature is invalid")
	edit("ML-DSA signature flipped", func(_ string, cps []SignedCheckpoint) []SignedCheckpoint {
		last(cps).Signature[7] ^= 1
		return cps
	}, "signature is invalid")
	edit("binding names another SLH key", func(_ string, cps []SignedCheckpoint) []SignedCheckpoint {
		last(cps).KeyBinding.SLHDSASHAKE = strings.Repeat("a", 64)
		return cps
	}, "signature is invalid")
	edit("slh.pub replaced by another key", func(dir string, cps []SignedCheckpoint) []SignedCheckpoint {
		other, _ := pqsig.GenerateSLHKey()
		_ = os.Remove(filepath.Join(dir, FileSLHPub))
		_ = pqsig.WriteSLHPublicKeyFile(filepath.Join(dir, FileSLHPub), other.Public())
		return cps
	}, "binds SLH-DSA key")
	edit("slh.pub deleted", func(dir string, cps []SignedCheckpoint) []SignedCheckpoint {
		_ = os.Remove(filepath.Join(dir, FileSLHPub))
		return cps
	}, FileSLHPub)
}

func TestDualDowngradeIsDetected(t *testing.T) {
	testutil.SkipUnderRace(t, "creates a dual log and signs")
	l, dir := newDualLog(t)
	if _, err := l.Append([]Entry{fileEntry("a")}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	cpPath := filepath.Join(dir, FileCheckpoints)

	// Deleting the SLH key must not let the log silently continue single-signed.
	keep, _ := os.ReadFile(filepath.Join(dir, FileSLHKey))
	if err := os.Remove(filepath.Join(dir, FileSLHKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "dual-signed") {
		t.Errorf("Open without slh.key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileSLHKey), keep, 0o600); err != nil {
		t.Fatal(err)
	}

	// Append a hand-made single-signed checkpoint after the dual ones: validly
	// signed by the log key, so only the downgrade rule can reject it.
	sk, _ := pqsig.ReadPrivateKeyFile(filepath.Join(dir, FileKey))
	ls := lines(t, cpPath)
	var prev SignedCheckpoint
	_ = json.Unmarshal(ls[len(ls)-1], &prev)
	forged, _ := SignCheckpoint(sk, prev.Checkpoint)
	line, _ := json.Marshal(forged)
	orig, _ := os.ReadFile(cpPath)
	if err := os.WriteFile(cpPath, append(append([]byte{}, orig...), append(line, '\n')...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Errorf("Verify of a downgraded log: %v", err)
	}
	// Open refuses to run on a stored dual checkpoint whose SLH signature was removed.
	prev.SLHSignature = nil
	stripped, _ := json.Marshal(prev)
	if err := os.WriteFile(cpPath, append(stripped, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Error("Open accepted a dual checkpoint whose SLH signature was removed")
	}
}
