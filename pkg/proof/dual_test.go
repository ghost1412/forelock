package proof

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/ghost1412/forelock/internal/testutil"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ghost1412/forelock/pkg/hashing"
	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

// dualFix is the checked-in dual-signed proof (testdata/v3.qproof: a log with
// two witnesses, made by `forelock anchor --wait-witnesses`) with its keys.
// Using it keeps most tests free of SLH-DSA signing, which costs ~0.75 s (and
// ~21 s under -race).
type dualFix struct {
	want  Expect
	entry log.Entry
	pk    *pqsig.PublicKey
	slh   *pqsig.SLHPublicKey
	w     []*pqsig.PublicKey
}

func getDual(t *testing.T) *dualFix {
	t.Helper()
	art, err := os.ReadFile("testdata/v3-artifact.txt")
	if err != nil {
		t.Fatal(err)
	}
	f := &dualFix{want: Expect{Type: log.TypeFile, Artifact: log.Artifact{Digests: hashing.SumBytes(art), Size: int64(len(art))}}}
	f.entry = fileEntry(string(art))
	if f.pk, err = pqsig.ReadPublicKeyFile("testdata/v3-log.pub"); err != nil {
		t.Fatal(err)
	}
	if f.slh, err = pqsig.ReadSLHPublicKeyFile("testdata/v3-slh.pub"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"testdata/v3-witness1.pub", "testdata/v3-witness2.pub"} {
		w, err := pqsig.ReadPublicKeyFile(n)
		if err != nil {
			t.Fatal(err)
		}
		f.w = append(f.w, w)
	}
	return f
}

// bundle returns a fresh copy of the golden version 3 bundle, without its
// cosignatures. embed selects whether the public keys stay embedded.
func (f *dualFix) bundle(t *testing.T, embed bool) *Bundle {
	t.Helper()
	b, err := ReadFile("testdata/v3.qproof")
	if err != nil {
		t.Fatal(err)
	}
	b.Cosignatures = nil
	if !embed {
		b.LogKey.PublicKey, b.SLHLogKey.PublicKey = nil, nil
	}
	return b
}

func (f *dualFix) both() Options {
	return Options{TrustedKey: f.pk, TrustedSLHKey: f.slh, RequireBoth: true}
}

// reparse pushes a bundle through JSON, applying edit to the generic form.
func reparse(t *testing.T, b *Bundle, edit func(m map[string]any)) (*Bundle, error) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(mustMarshal(t, b), &m); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(m)
	}
	data, _ := json.Marshal(m)
	return Parse(data)
}

func TestDualBundleRoundTrip(t *testing.T) {
	f := getDual(t)
	for _, embed := range []bool{true, false} {
		b := f.bundle(t, embed)
		if b.Version != Version3 || b.SLHLogKey == nil || b.Checkpoint.KeyBinding == nil {
			t.Fatalf("bundle %+v is not version 3", b)
		}
		if embed != (len(b.SLHLogKey.PublicKey) != 0) || embed != (len(b.LogKey.PublicKey) != 0) {
			t.Errorf("embed=%v but keys embedded: ml=%d slh=%d", embed, len(b.LogKey.PublicKey), len(b.SLHLogKey.PublicKey))
		}
		parsed, err := Parse(mustMarshal(t, b))
		if err != nil {
			t.Fatal(err)
		}
		res, err := Verify(parsed, f.want, f.both())
		if err != nil {
			t.Fatalf("embed=%v: %v", embed, err)
		}
		if !res.Dual || !res.SLHVerified || !res.SLHKeyTrusted || !res.KeyTrusted || res.SLHFingerprint != f.slh.Fingerprint() {
			t.Errorf("result %+v", res)
		}
	}
}

func TestDualDefaultModes(t *testing.T) {
	f := getDual(t)
	b := f.bundle(t, true)

	// Nothing pinned: the embedded SLH key is checked, flagged not pinned.
	res, err := Verify(b, f.want, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Dual || !res.SLHVerified || res.SLHKeyTrusted || res.KeyTrusted {
		t.Errorf("unpinned result %+v", res)
	}
	// Only the ML-DSA key pinned (the pre-existing flow): the second signature
	// is still checked against the embedded key and reported as unpinned.
	res, err = Verify(b, f.want, Options{TrustedKey: f.pk})
	if err != nil {
		t.Fatal(err)
	}
	if !res.KeyTrusted || !res.SLHVerified || res.SLHKeyTrusted {
		t.Errorf("ML-DSA-pinned result %+v", res)
	}
	// Only the SLH key pinned.
	res, err = Verify(b, f.want, Options{TrustedSLHKey: f.slh})
	if err != nil {
		t.Fatal(err)
	}
	if res.KeyTrusted || !res.SLHKeyTrusted || !res.SLHVerified {
		t.Errorf("SLH-pinned result %+v", res)
	}
	// No embedded SLH key and none pinned: present but not verified.
	b2 := f.bundle(t, false)
	res, err = Verify(b2, f.want, Options{TrustedKey: f.pk})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Dual || res.SLHVerified || res.SLHKeyTrusted {
		t.Errorf("no-key result %+v", res)
	}
	// ... and with the pinned key it verifies.
	if res, err = Verify(b2, f.want, Options{TrustedKey: f.pk, TrustedSLHKey: f.slh}); err != nil || !res.SLHVerified {
		t.Errorf("pinned: %+v %v", res, err)
	}
}

func TestRequireBothRules(t *testing.T) {
	f := getDual(t)
	b := f.bundle(t, true)

	if _, err := Verify(b, f.want, Options{TrustedKey: f.pk, RequireBoth: true}); !errors.Is(err, ErrBothNotPinned) {
		t.Errorf("only ML-DSA pinned: %v", err)
	}
	if _, err := Verify(b, f.want, Options{TrustedSLHKey: f.slh, RequireBoth: true}); !errors.Is(err, ErrBothNotPinned) {
		t.Errorf("only SLH pinned: %v", err)
	}
	if _, err := Verify(b, f.want, Options{RequireBoth: true}); !errors.Is(err, ErrBothNotPinned) {
		t.Errorf("nothing pinned: %v", err)
	}
	// Wrong pinned keys.
	otherML, _ := pqsig.GenerateKey()
	otherSLH, _ := pqsig.GenerateSLHKey()
	if _, err := Verify(b, f.want, Options{TrustedKey: otherML.Public(), TrustedSLHKey: f.slh, RequireBoth: true}); !errors.Is(err, ErrKeyMismatch) {
		t.Errorf("wrong ML-DSA pin: %v", err)
	}
	if _, err := Verify(b, f.want, Options{TrustedKey: f.pk, TrustedSLHKey: otherSLH.Public(), RequireBoth: true}); !errors.Is(err, ErrSLHKeyMismatch) {
		t.Errorf("wrong SLH pin: %v", err)
	}
	// A wrong SLH pin fails even without RequireBoth: a supplied key is a
	// statement of trust, not a hint to be skipped.
	if _, err := Verify(b, f.want, Options{TrustedKey: f.pk, TrustedSLHKey: otherSLH.Public()}); !errors.Is(err, ErrSLHKeyMismatch) {
		t.Errorf("wrong SLH pin without RequireBoth: %v", err)
	}
	// A pinned SLH key given for a single-signed proof is not an error unless
	// RequireBoth is set: the proof is valid single-signed evidence.
	g1, _ := ReadFile("testdata/v1.qproof")
	art, _ := os.ReadFile("testdata/v1-artifact.txt")
	want1 := Expect{Type: log.TypeFile, Artifact: log.Artifact{Digests: hashing.SumBytes(art), Size: int64(len(art))}}
	pk1, _ := pqsig.ReadPublicKeyFile("testdata/v1-log.pub")
	res, err := Verify(g1, want1, Options{TrustedKey: pk1, TrustedSLHKey: f.slh})
	if err != nil || res.Dual || res.SLHVerified {
		t.Errorf("single-signed proof, default mode: %+v %v", res, err)
	}
	if _, err := Verify(g1, want1, Options{TrustedKey: pk1, TrustedSLHKey: f.slh, RequireBoth: true}); !errors.Is(err, ErrNotDualSigned) {
		t.Errorf("single-signed proof with RequireBoth: %v", err)
	}
}

func TestV1AndV2GoldenProofsStillVerify(t *testing.T) {
	// Version 1: produced by the Phase 1 binary.
	art, _ := os.ReadFile("testdata/v1-artifact.txt")
	b1, err := ReadFile("testdata/v1.qproof")
	if err != nil {
		t.Fatal(err)
	}
	pk1, _ := pqsig.ReadPublicKeyFile("testdata/v1-log.pub")
	want1 := Expect{Type: log.TypeFile, Artifact: log.Artifact{Digests: hashing.SumBytes(art), Size: int64(len(art))}}
	res, err := Verify(b1, want1, Options{TrustedKey: pk1})
	if err != nil || res.Dual || !res.KeyTrusted {
		t.Fatalf("v1: %+v %v", res, err)
	}
	slh, _ := pqsig.GenerateSLHKey()
	if _, err := Verify(b1, want1, Options{TrustedKey: pk1, TrustedSLHKey: slh.Public(), RequireBoth: true}); !errors.Is(err, ErrNotDualSigned) {
		t.Errorf("v1 with RequireBoth: %v", err)
	}

	// Version 2: produced by the Phase 2 binary (log with two witnesses),
	// before dual signing existed.
	art2, _ := os.ReadFile("testdata/v2-artifact.txt")
	b2, err := ReadFile("testdata/v2.qproof")
	if err != nil {
		t.Fatal(err)
	}
	if b2.Version != 2 || len(b2.Cosignatures) != 2 || b2.SLHLogKey != nil || b2.Checkpoint.IsDual() {
		t.Fatalf("golden v2 proof is version %d with %d cosignatures", b2.Version, len(b2.Cosignatures))
	}
	pk2, _ := pqsig.ReadPublicKeyFile("testdata/v2-log.pub")
	w1, _ := pqsig.ReadPublicKeyFile("testdata/v2-witness1.pub")
	w2, _ := pqsig.ReadPublicKeyFile("testdata/v2-witness2.pub")
	want2 := Expect{Type: log.TypeFile, Artifact: log.Artifact{Digests: hashing.SumBytes(art2), Size: int64(len(art2))}}
	res, err = Verify(b2, want2, Options{TrustedKey: pk2, WitnessKeys: []*pqsig.PublicKey{w1, w2}, Quorum: 2})
	if err != nil {
		t.Fatalf("v2: %v", err)
	}
	if res.Dual || res.WitnessQuorum != 2 || len(res.Witnesses) != 2 {
		t.Errorf("v2 result %+v", res)
	}
	if _, err := Verify(b2, want2, Options{TrustedKey: pk2, TrustedSLHKey: slh.Public(), RequireBoth: true}); !errors.Is(err, ErrNotDualSigned) {
		t.Errorf("v2 with RequireBoth: %v", err)
	}
	// Re-marshalling a parsed old proof reproduces valid JSON of the same version.
	again, err := Parse(mustMarshal(t, b2))
	if err != nil || again.Version != 2 {
		t.Errorf("re-marshal: %v", err)
	}
}

// The checked-in version 3 proof pins the dual canonical form and contexts: if
// either changes, this stops verifying.
func TestV3GoldenProof(t *testing.T) {
	f := getDual(t)
	b, err := ReadFile("testdata/v3.qproof")
	if err != nil {
		t.Fatal(err)
	}
	if b.Version != 3 || len(b.Cosignatures) != 2 {
		t.Fatalf("golden v3 proof: version %d, %d cosignatures", b.Version, len(b.Cosignatures))
	}
	o := f.both()
	o.WitnessKeys, o.Quorum = f.w, 2
	res, err := Verify(b, f.want, o)
	if err != nil {
		t.Fatal(err)
	}
	if !res.SLHVerified || !res.SLHKeyTrusted || len(res.Witnesses) != 2 {
		t.Errorf("result %+v", res)
	}
	msg, _ := b.Checkpoint.Canonical()
	if !strings.HasPrefix(string(msg), "forelock-checkpoint-v2\n") ||
		!strings.Contains(string(msg), "key-ml-dsa-65: "+f.pk.Fingerprint()+"\nkey-slh-dsa-shake-128s: "+f.slh.Fingerprint()+"\n") {
		t.Errorf("canonical bytes:\n%s", msg)
	}
}

func TestV3ParseRules(t *testing.T) {
	f := getDual(t)
	b := f.bundle(t, true)
	if _, err := reparse(t, b, nil); err != nil {
		t.Fatal(err)
	}
	cp := func(m map[string]any) map[string]any { return m["checkpoint"].(map[string]any) }
	bad := map[string]func(m map[string]any){
		"missing slh_log_key":   func(m map[string]any) { delete(m, "slh_log_key") },
		"missing slh_signature": func(m map[string]any) { delete(cp(m), "slh_signature") },
		"missing key_binding":   func(m map[string]any) { delete(cp(m), "key_binding") },
		"empty slh_signature":   func(m map[string]any) { cp(m)["slh_signature"] = "" },
		"short slh_signature": func(m map[string]any) {
			cp(m)["slh_signature"] = base64.StdEncoding.EncodeToString(make([]byte, 7855))
		},
		"long slh_signature": func(m map[string]any) {
			cp(m)["slh_signature"] = base64.StdEncoding.EncodeToString(make([]byte, 7857))
		},
		"unknown slh field":     func(m map[string]any) { m["slh_log_key"].(map[string]any)["extra"] = 1 },
		"unknown binding field": func(m map[string]any) { cp(m)["key_binding"].(map[string]any)["extra"] = "x" },
		"binding ml mismatch": func(m map[string]any) {
			cp(m)["key_binding"].(map[string]any)["ml_dsa_65"] = strings.Repeat("0", 64)
		},
		"binding slh mismatch": func(m map[string]any) {
			cp(m)["key_binding"].(map[string]any)["slh_dsa_shake_128s"] = strings.Repeat("1", 64)
		},
		"slh_log_key fp mismatch": func(m map[string]any) { m["slh_log_key"].(map[string]any)["fingerprint"] = strings.Repeat("2", 64) },
		"uppercase binding": func(m map[string]any) {
			cp(m)["key_binding"].(map[string]any)["ml_dsa_65"] = strings.ToUpper(b.LogKey.Fingerprint)
		},
		"embedded slh key wrong": func(m map[string]any) {
			m["slh_log_key"].(map[string]any)["public_key"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
		},
		"embedded slh key short": func(m map[string]any) {
			m["slh_log_key"].(map[string]any)["public_key"] = base64.StdEncoding.EncodeToString(make([]byte, 31))
		},
		"version 4":          func(m map[string]any) { m["version"] = 4 },
		"version 2 with slh": func(m map[string]any) { m["version"] = 2 },
		"version 1 with slh": func(m map[string]any) { m["version"] = 1 },
	}
	for name, edit := range bad {
		if _, err := reparse(t, b, edit); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: got %v, want ErrFormat", name, err)
		}
	}

	// Dual fields smuggled into v1 and v2 bundles are rejected individually.
	g1, _ := ReadFile("testdata/v1.qproof")
	for name, edit := range map[string]func(*Bundle){
		"v1 + slh_log_key":   func(b *Bundle) { b.SLHLogKey = &LogKey{Fingerprint: strings.Repeat("a", 64)} },
		"v1 + key_binding":   func(b *Bundle) { b.Checkpoint.KeyBinding = &log.KeyBinding{} },
		"v1 + slh_signature": func(b *Bundle) { b.Checkpoint.SLHSignature = []byte{1} },
	} {
		x := *g1
		edit(&x)
		if _, err := Parse(mustMarshal(t, &x)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: parse got %v", name, err)
		}
		if _, err := Verify(&x, Expect{}, Options{}); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: verify got %v", name, err)
		}
	}
	// Verify (not only Parse) re-checks the shape of in-memory bundles.
	x := *b
	x.SLHLogKey = nil
	if _, err := Verify(&x, f.want, Options{TrustedKey: f.pk}); !errors.Is(err, ErrFormat) {
		t.Errorf("Verify without slh_log_key: %v", err)
	}
}

// TestV3TamperEveryRegion flips bytes across the whole second signature:
// the randomizer R, the FORS signature and the hypertree signature, then a
// stride over the rest. Every flip must fail, while the ML-DSA half still
// passes.
func TestV3TamperEveryRegion(t *testing.T) {
	f := getDual(t)
	b := f.bundle(t, true)
	const n, forsLen = 16, 14 * (12 + 1) * 16 // SLH-DSA-SHAKE-128s: R, then FORS (k*(a+1)*n)
	regions := map[string][]int{
		"R":         {0, n / 2, n - 1},
		"FORS":      {n, n + 1, n + forsLen/2, n + forsLen - 1},
		"hypertree": {n + forsLen, n + forsLen + 1, (n + forsLen + pqsig.SLHSignatureSize) / 2, pqsig.SLHSignatureSize - 1},
	}
	for name, offs := range regions {
		for _, off := range offs {
			x := *b
			x.Checkpoint.SLHSignature = bytes.Clone(b.Checkpoint.SLHSignature)
			x.Checkpoint.SLHSignature[off] ^= 0x01
			if _, err := Verify(&x, f.want, f.both()); !errors.Is(err, ErrSLHSignature) {
				t.Errorf("%s byte %d flipped: got %v, want ErrSLHSignature", name, off, err)
			}
		}
	}
	for off := 0; off < pqsig.SLHSignatureSize; off += 211 {
		for _, bit := range []byte{0x01, 0x80} {
			x := *b
			x.Checkpoint.SLHSignature = bytes.Clone(b.Checkpoint.SLHSignature)
			x.Checkpoint.SLHSignature[off] ^= bit
			if _, err := Verify(&x, f.want, Options{TrustedKey: f.pk, TrustedSLHKey: f.slh}); !errors.Is(err, ErrSLHSignature) {
				t.Fatalf("byte %d bit %#x: got %v", off, bit, err)
			}
		}
	}
	// The same flips against the embedded key (no pin) fail too.
	x := *b
	x.Checkpoint.SLHSignature = bytes.Clone(b.Checkpoint.SLHSignature)
	x.Checkpoint.SLHSignature[4000] ^= 1
	if _, err := Verify(&x, f.want, Options{}); !errors.Is(err, ErrSLHSignature) {
		t.Errorf("embedded-key check accepted a flipped signature: %v", err)
	}
	// Flipping the ML-DSA signature fails with the ML-DSA error, in every region.
	for _, off := range []int{0, 1, 1000, 3308} {
		x := *b
		x.Checkpoint.Signature = bytes.Clone(b.Checkpoint.Signature)
		x.Checkpoint.Signature[off] ^= 0x01
		if _, err := Verify(&x, f.want, f.both()); !errors.Is(err, ErrSignature) {
			t.Errorf("ML-DSA byte %d flipped: got %v", off, err)
		}
	}
	// Truncated / extended second signature never reaches verification.
	for _, sig := range [][]byte{b.Checkpoint.SLHSignature[:7855], append(bytes.Clone(b.Checkpoint.SLHSignature), 0), nil} {
		x := *b
		x.Checkpoint.SLHSignature = sig
		if _, err := Verify(&x, f.want, f.both()); !errors.Is(err, ErrFormat) {
			t.Errorf("signature of %d bytes: got %v, want ErrFormat", len(sig), err)
		}
	}
}

func TestV3SwapAndReplay(t *testing.T) {
	f := getDual(t)
	b := f.bundle(t, true)

	// Relabelling the proof with another SLH-DSA key: the fingerprint then
	// disagrees with the signed binding.
	rogue, _ := pqsig.GenerateSLHKey()
	y := *b
	y.SLHLogKey = &LogKey{Fingerprint: rogue.Public().Fingerprint(), PublicKey: rogue.Public().Bytes()}
	if _, err := Verify(&y, f.want, Options{}); !errors.Is(err, ErrFormat) {
		t.Errorf("relabelled slh_log_key: %v", err)
	}
	// Rewriting the binding as well: the ML-DSA signature, which covered the
	// old binding, no longer verifies, so there is no replay under another
	// key set.
	z := *b
	kb := *b.Checkpoint.KeyBinding
	kb.SLHDSASHAKE = rogue.Public().Fingerprint()
	z.Checkpoint.KeyBinding = &kb
	z.SLHLogKey = &LogKey{Fingerprint: rogue.Public().Fingerprint(), PublicKey: rogue.Public().Bytes()}
	z.Checkpoint.SLHSignature = make([]byte, pqsig.SLHSignatureSize) // (garbage: the ML-DSA check comes first)
	if _, err := Verify(&z, f.want, Options{TrustedKey: f.pk}); !errors.Is(err, ErrSignature) {
		t.Errorf("rewritten SLH binding: got %v, want ErrSignature", err)
	}
	// A different SLH-DSA key pinned: refused before any signature is trusted.
	if _, err := Verify(b, f.want, Options{TrustedKey: f.pk, TrustedSLHKey: rogue.Public()}); !errors.Is(err, ErrSLHKeyMismatch) {
		t.Errorf("another SLH-DSA key pinned: %v", err)
	}
	// An SLH signature from another checkpoint (different signed bytes) of the
	// same key is no good here: use the checkpoint of the first golden log.
	other := f.bundle(t, true)
	other.Checkpoint.TreeSize++
	if err := other.Checkpoint.VerifySLH(f.slh); err == nil {
		t.Error("SLH signature replayed onto another checkpoint verified")
	}

	// An SLH signature made by another key over the exact same bytes.
	testutil.SkipUnderRace(t, "signs with SLH-DSA")
	msg, _ := b.Checkpoint.Canonical()
	rogueSig, err := rogue.Sign(msg, []byte(log.DualSLHContext))
	if err != nil {
		t.Fatal(err)
	}
	x := *b
	x.Checkpoint.SLHSignature = rogueSig
	if _, err := Verify(&x, f.want, f.both()); !errors.Is(err, ErrSLHSignature) {
		t.Errorf("signature from another key: %v", err)
	}
	if _, err := Verify(&x, f.want, Options{TrustedKey: f.pk}); !errors.Is(err, ErrSLHSignature) {
		t.Errorf("signature from another key (embedded): %v", err)
	}
	// The attacker's own, genuine proof half under a binding that names their
	// key, with the ML-DSA signature of the original: cannot be replayed.
	nmsg, _ := z.Checkpoint.Canonical()
	z.Checkpoint.SLHSignature, _ = rogue.Sign(nmsg, []byte(log.DualSLHContext))
	if err := z.Checkpoint.VerifySLH(rogue.Public()); err != nil {
		t.Fatalf("the attacker's own half should verify: %v", err)
	}
	if _, err := Verify(&z, f.want, Options{TrustedKey: f.pk}); !errors.Is(err, ErrSignature) {
		t.Errorf("attacker half + original ML-DSA signature: %v", err)
	}
}

func TestV3DroppedSecondSignature(t *testing.T) {
	f := getDual(t)
	b := f.bundle(t, true)

	// 1. Remove the SLH fields but leave version 3: the parser refuses.
	if _, err := reparse(t, b, func(m map[string]any) {
		delete(m, "slh_log_key")
		delete(m["checkpoint"].(map[string]any), "slh_signature")
	}); !errors.Is(err, ErrFormat) {
		t.Errorf("version 3 without the second signature: %v", err)
	}
	// 2. Remove everything dual and call it version 1: the ML-DSA signature was
	// made over the dual bytes and no longer verifies.
	downgraded, err := reparse(t, b, func(m map[string]any) {
		m["version"] = 1
		delete(m, "slh_log_key")
		delete(m, "cosignatures")
		cp := m["checkpoint"].(map[string]any)
		delete(cp, "slh_signature")
		delete(cp, "key_binding")
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []Options{{TrustedKey: f.pk}, f.both(), {}} {
		if _, err := Verify(downgraded, f.want, o); err == nil {
			t.Errorf("downgraded proof verified with options %+v", o)
		}
	}
	if _, err := Verify(downgraded, f.want, f.both()); !errors.Is(err, ErrNotDualSigned) {
		t.Errorf("RequireBoth on a downgraded proof: %v", err)
	}
	if _, err := Verify(downgraded, f.want, Options{TrustedKey: f.pk}); !errors.Is(err, ErrSignature) {
		t.Errorf("downgraded proof, default mode: %v, want ErrSignature", err)
	}
	// 3. Keep the binding but drop only the SLH signature, in memory: the
	// checkpoint then names two keys but proves one.
	x := *b
	x.Checkpoint.SLHSignature = nil
	if _, err := Verify(&x, f.want, f.both()); !errors.Is(err, ErrFormat) {
		t.Errorf("binding without SLH signature: %v", err)
	}
}

func TestV3WithCosignatures(t *testing.T) {
	f := getDual(t)
	// The golden bundle carries the cosignatures of two real witnesses.
	b, err := ReadFile("testdata/v3.qproof")
	if err != nil {
		t.Fatal(err)
	}
	o := f.both()
	o.WitnessKeys, o.Quorum = f.w, 2
	res, err := Verify(b, f.want, o)
	if err != nil || len(res.Witnesses) != 2 || !res.SLHVerified {
		t.Fatalf("result %+v err %v", res, err)
	}
	// Attaching cosignatures to a version 3 bundle keeps it version 3.
	ws := newWitnessKeys(t, 2)
	nb := f.bundle(t, true)
	var cs []witness.Cosignature
	for i, sk := range ws.sks {
		c, err := witness.Sign(sk, nb.Checkpoint.Checkpoint, nb.Checkpoint.Timestamp.Add(time.Duration(i+1)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	nb.AttachCosignatures(cs)
	if nb.Version != Version3 {
		t.Fatalf("attaching cosignatures changed the version to %d", nb.Version)
	}
	parsed, err := Parse(mustMarshal(t, nb))
	if err != nil {
		t.Fatal(err)
	}
	o.WitnessKeys = ws.pubs
	if res, err = Verify(parsed, f.want, o); err != nil || len(res.Witnesses) != 2 {
		t.Fatalf("result %+v err %v", res, err)
	}
	// The cosignature covers (origin, size, root, time), not the key set or the
	// signatures, so the second signature does not disturb the quorum.
	if err := cs[0].Verify(nb.Checkpoint.Checkpoint, ws.pubs[0]); err != nil {
		t.Error(err)
	}
	// Witness counting still fails closed: a quorum of 3 of 2 keys is an error.
	o.Quorum = 3
	if _, err := Verify(parsed, f.want, o); !errors.Is(err, ErrQuorumConfig) {
		t.Errorf("quorum 3 of 2: %v", err)
	}
}
