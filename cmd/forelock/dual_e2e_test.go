package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghost1412/forelock/internal/testutil"
)

type dualEnv struct {
	dir, logDir, logPub, slhPub, file, proofPath string
}

func newDualEnv(t *testing.T) dualEnv {
	t.Helper()
	dir := t.TempDir()
	e := dualEnv{dir: dir, logDir: filepath.Join(dir, "log")}
	e.logPub, e.slhPub = filepath.Join(e.logDir, "log.pub"), filepath.Join(e.logDir, "slh.pub")
	e.file = filepath.Join(dir, "contract.txt")
	e.proofPath = e.file + ".qproof"
	write(t, e.file, "I agree to pay 100 coins.\n")
	return e
}

func (e dualEnv) verify(t *testing.T, extra ...string) result {
	t.Helper()
	return forelock(t, append([]string{"verify", e.file, e.proofPath}, extra...)...)
}

func (e dualEnv) both() []string {
	return []string{"--pubkey", e.logPub, "--pubkey-slh", e.slhPub, "--require-both"}
}

func TestDualCLIEndToEnd(t *testing.T) {
	e := newDualEnv(t)
	r := mustOK(t, "log", "init", "--dual", "--dir", e.logDir)
	for _, want := range []string{"SLH-DSA key fingerprint:", "slh.pub", "slh.key", "SLH-DSA-SHAKE-128s"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("log init --dual output lacks %q:\n%s", want, r.stdout)
		}
	}
	for name, perm := range map[string]os.FileMode{"log.key": 0o600, "slh.key": 0o600, "slh.pub": 0o644} {
		st, err := os.Stat(filepath.Join(e.logDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if testutil.PermsEnforced && st.Mode().Perm() != perm {
			t.Errorf("%s mode %v, want %v", name, st.Mode().Perm(), perm)
		}
	}
	r = mustOK(t, "anchor", e.file, "--dir", e.logDir, "--pubkey", e.logPub, "--pubkey-slh", e.slhPub, "--require-both")
	if !strings.Contains(r.stdout, "proof version 3") {
		t.Errorf("anchor output: %s", r.stdout)
	}
	if !strings.Contains(read(t, e.proofPath), `"version": 3`) {
		t.Fatal("dual proof is not version 3")
	}

	// Both pinned and required: the strong result, with each key's status shown.
	r = e.verify(t, e.both()...)
	if r.code != 0 {
		t.Fatalf("exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}
	for _, want := range []string{
		"signature 1: ML-DSA-65 VERIFIED", ", PINNED)",
		"signature 2: SLH-DSA-SHAKE-128s VERIFIED", "PINNED: matches " + e.slhPub,
		"dual-signed: BOTH signatures verified under pinned keys",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, r.stdout)
		}
	}
	if r.err != "" {
		t.Errorf("unexpected stderr: %s", r.err)
	}

	// Default mode with only the ML-DSA key pinned: the second signature is
	// checked against the embedded key and the output says it is not pinned.
	r = e.verify(t, "--pubkey", e.logPub)
	if r.code != 0 || !strings.Contains(r.stdout, "signature 2: SLH-DSA-SHAKE-128s VERIFIED (key ") ||
		!strings.Contains(r.stdout, "NOT PINNED: checked only against the key embedded in the proof") ||
		!strings.Contains(r.err, "SLH-DSA key was NOT independently pinned") {
		t.Fatalf("default mode: exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}
	// Nothing pinned: both warnings.
	r = e.verify(t)
	if r.code != 0 || !strings.Contains(r.err, "SLH-DSA key was NOT independently pinned") ||
		!strings.Contains(r.err, "public key was NOT independently verified") {
		t.Fatalf("unpinned: exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}
	// Only the SLH key pinned.
	r = e.verify(t, "--pubkey-slh", e.slhPub)
	if r.code != 0 || !strings.Contains(r.stdout, "signature 1: ML-DSA-65 VERIFIED (key ") || !strings.Contains(r.stdout, "NOT PINNED)") ||
		!strings.Contains(r.stdout, "PINNED: matches") {
		t.Fatalf("slh only: exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}

	// --require-both needs both pins: a usage error, not a weaker check.
	for _, args := range [][]string{{"--require-both"}, {"--require-both", "--pubkey", e.logPub}, {"--require-both", "--pubkey-slh", e.slhPub}} {
		if r := e.verify(t, args...); r.code != 2 || !strings.Contains(r.err, "--require-both needs both") {
			t.Errorf("%v: exit %d %s", args, r.code, r.err)
		}
	}

	// A modified artifact still fails.
	write(t, e.file, "I agree to pay NOTHING.\n")
	if r := e.verify(t, e.both()...); r.code != 1 || !strings.Contains(r.err, "does not match") {
		t.Errorf("tampered file: exit %d %s", r.code, r.err)
	}
	write(t, e.file, "I agree to pay 100 coins.\n")

	r = mustOK(t, "log", "verify", "--dir", e.logDir)
	if !strings.Contains(r.stdout, "also verified under SLH-DSA key") {
		t.Errorf("log verify output: %s", r.stdout)
	}

	dualCLITamper(t, e)
}

// Another dual log's keys, pinned against this log's proofs and anchors, are
// refused, key by key; and a self-consistent proof from another log fails
// under our pins.
func TestDualCLIOtherLogKeys(t *testing.T) {
	testutil.SkipUnderRace(t, "creates and signs with two more dual logs")
	e := newDualEnv(t)
	mustOK(t, "log", "init", "--dual", "--dir", e.logDir)
	mustOK(t, "anchor", e.file, "--dir", e.logDir, "--pubkey", e.logPub)
	// Another log's keys pinned: refused, for each key separately.
	other := filepath.Join(e.dir, "other")
	mustOK(t, "log", "init", "--dual", "--dir", other)
	op, os2 := filepath.Join(other, "log.pub"), filepath.Join(other, "slh.pub")
	if r := e.verify(t, "--pubkey", op, "--pubkey-slh", e.slhPub, "--require-both"); r.code != 1 || !strings.Contains(r.err, "different log") {
		t.Errorf("wrong ML-DSA pin: exit %d %s", r.code, r.err)
	}
	if r := e.verify(t, "--pubkey", e.logPub, "--pubkey-slh", os2, "--require-both"); r.code != 1 || !strings.Contains(r.err, "different SLH-DSA key") {
		t.Errorf("wrong SLH-DSA pin: exit %d %s", r.code, r.err)
	}
	// ... and anchoring against a log that does not match the pins fails.
	f2 := filepath.Join(e.dir, "f2.txt")
	write(t, f2, "x\n")
	mustFail(t, "anchor", f2, "--dir", e.logDir, "--pubkey", e.logPub, "--pubkey-slh", os2)
	// A genuine, self-consistent proof of the other log does not verify under
	// our pins, and without pins it only warns.
	of := filepath.Join(e.dir, "other.txt")
	write(t, of, "other\n")
	mustOK(t, "anchor", of, "--dir", other)
	if r := forelock(t, append([]string{"verify", of, of + ".qproof"}, e.both()...)...); r.code != 1 {
		t.Errorf("foreign proof under our pins: exit %d\n%s", r.code, r.stdout)
	}
	if r := forelock(t, "verify", of, of+".qproof"); r.code != 0 || !strings.Contains(r.err, "NOT independently") {
		t.Errorf("foreign proof, nothing pinned should warn: exit %d\n%s", r.code, r.err)
	}

}

// Every way of removing or damaging the second signature is caught.
func dualCLITamper(t *testing.T, e dualEnv) {
	t.Helper()
	orig := read(t, e.proofPath)
	reset := func() { write(t, e.proofPath, orig) }
	modes := map[string][]string{"default": {"--pubkey", e.logPub, "--pubkey-slh", e.slhPub}, "require-both": e.both()}

	flip := func(field string, off int) func(m map[string]any) {
		return func(m map[string]any) {
			cp := sub(m, "checkpoint")
			raw, _ := base64.StdEncoding.DecodeString(cp[field].(string))
			raw[off] ^= 0x01
			cp[field] = base64.StdEncoding.EncodeToString(raw)
		}
	}
	cases := map[string]func(m map[string]any){
		"SLH signature byte in R":         flip("slh_signature", 3),
		"SLH signature byte in FORS":      flip("slh_signature", 16+1000),
		"SLH signature byte in hypertree": flip("slh_signature", 16+2912+2000),
		"SLH signature last byte":         flip("slh_signature", 7855),
		"ML-DSA signature byte":           flip("signature", 500),
		"second signature removed":        func(m map[string]any) { delete(sub(m, "checkpoint"), "slh_signature") },
		"slh_log_key removed":             func(m map[string]any) { delete(m, "slh_log_key") },
		"key_binding removed":             func(m map[string]any) { delete(sub(m, "checkpoint"), "key_binding") },
		"downgraded to version 1": func(m map[string]any) {
			m["version"] = 1
			delete(m, "slh_log_key")
			delete(sub(m, "checkpoint"), "slh_signature")
			delete(sub(m, "checkpoint"), "key_binding")
		},
		"binding SLH fingerprint changed": func(m map[string]any) {
			sub(sub(m, "checkpoint"), "key_binding")["slh_dsa_shake_128s"] = strings.Repeat("0", 64)
		},
		"slh_log_key fingerprint changed": func(m map[string]any) { sub(m, "slh_log_key")["fingerprint"] = strings.Repeat("0", 64) },
		"checkpoint root changed": func(m map[string]any) {
			sub(m, "checkpoint")["root_hash"] = flipFirst(sub(m, "checkpoint")["root_hash"].(string))
		},
	}
	for name, edit := range cases {
		for mode, args := range modes {
			reset()
			editProof(t, e.proofPath, edit)
			if r := e.verify(t, args...); r.code != 1 {
				t.Errorf("%s (%s): exit %d, want 1\n%s\n%s", name, mode, r.code, r.stdout, r.err)
			}
		}
	}
	reset()
	if r := e.verify(t, e.both()...); r.code != 0 {
		t.Fatalf("restored proof no longer verifies: %s %s", r.stdout, r.err)
	}
}

func TestUpgradeCLIKeepsOldProofs(t *testing.T) {
	testutil.SkipUnderRace(t, "upgrades a log and signs several dual checkpoints")
	e := newDualEnv(t)
	mustOK(t, "log", "init", "--dir", e.logDir)
	if _, err := os.Stat(e.slhPub); err == nil {
		t.Fatal("plain log init created an SLH-DSA key")
	}
	mustOK(t, "anchor", e.file, "--dir", e.logDir, "--pubkey", e.logPub)
	oldProof := e.proofPath
	if !strings.Contains(read(t, oldProof), `"version": 1`) {
		t.Fatal("single-key proof is not version 1")
	}
	checkpointsBefore := read(t, filepath.Join(e.logDir, "checkpoints.jsonl"))

	// Usage: --dual is required.
	if r := forelock(t, "log", "upgrade", "--dir", e.logDir); r.code != 2 {
		t.Errorf("upgrade without --dual: exit %d", r.code)
	}
	r := mustOK(t, "log", "upgrade", "--dual", "--dir", e.logDir)
	for _, want := range []string{"Upgraded the log", "earlier checkpoint(s) left untouched", "slh.pub"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("upgrade output lacks %q:\n%s", want, r.stdout)
		}
	}
	if after := read(t, filepath.Join(e.logDir, "checkpoints.jsonl")); !strings.HasPrefix(after, checkpointsBefore) {
		t.Error("upgrade rewrote history")
	}
	if r := forelock(t, "log", "upgrade", "--dual", "--dir", e.logDir); r.code != 1 || !strings.Contains(r.err, "already") {
		t.Errorf("second upgrade: exit %d %s", r.code, r.err)
	}

	// The proof made before the upgrade still verifies exactly as before, and
	// is honestly reported as single-signed.
	r = forelock(t, "verify", e.file, oldProof, "--pubkey", e.logPub)
	if r.code != 0 || strings.Contains(r.stdout, "signature 2") {
		t.Fatalf("old proof: exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}
	r = forelock(t, "verify", e.file, oldProof, "--pubkey", e.logPub, "--pubkey-slh", e.slhPub)
	if r.code != 0 || !strings.Contains(r.stdout, "signature 2: NOT PRESENT") || !strings.Contains(r.err, "has no SLH-DSA signature") {
		t.Fatalf("old proof with --pubkey-slh: exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}
	r = forelock(t, "verify", e.file, oldProof, "--pubkey", e.logPub, "--pubkey-slh", e.slhPub, "--require-both")
	if r.code != 1 || !strings.Contains(r.err, "no SLH-DSA signature") || !strings.Contains(r.err, "predates dual signing") {
		t.Fatalf("old proof with --require-both: exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}

	// New anchors carry both signatures; the same log key verifies both kinds.
	f2 := filepath.Join(e.dir, "second.txt")
	write(t, f2, "after the upgrade\n")
	mustOK(t, "anchor", f2, "--dir", e.logDir, "--pubkey", e.logPub, "--pubkey-slh", e.slhPub, "--require-both")
	if r := forelock(t, "verify", f2, f2+".qproof", "--pubkey", e.logPub, "--pubkey-slh", e.slhPub, "--require-both"); r.code != 0 {
		t.Fatalf("new proof: exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}
	r = mustOK(t, "log", "verify", "--dir", e.logDir)
	if !strings.Contains(r.stdout, "of 3 checkpoints also verified") && !strings.Contains(r.stdout, "of 4 checkpoints also verified") {
		t.Errorf("log verify output: %s", r.stdout)
	}
	// --require-both at anchor time against a log that is not dual fails.
	single := filepath.Join(e.dir, "single")
	mustOK(t, "log", "init", "--dir", single)
	f3 := filepath.Join(e.dir, "third.txt")
	write(t, f3, "z\n")
	r = forelock(t, "anchor", f3, "--dir", single, "--pubkey", filepath.Join(single, "log.pub"), "--pubkey-slh", e.slhPub, "--require-both")
	if r.code != 1 || !strings.Contains(r.err, "no SLH-DSA signature") {
		t.Errorf("anchor --require-both on a single-key log: exit %d %s", r.code, r.err)
	}
	if _, err := os.Stat(f3 + ".qproof"); err == nil {
		t.Error("a proof was written although --require-both failed")
	}
}

func TestDualCLIWithWitnesses(t *testing.T) {
	testutil.SkipUnderRace(t, "runs a witnessed dual log")
	e := newDualEnv(t)
	mustOK(t, "log", "init", "--dual", "--dir", e.logDir)
	var wPubs, wURLs []string
	for i := 0; i < 2; i++ {
		d := filepath.Join(e.dir, "w"+string(rune('1'+i)))
		mustOK(t, "witness", "init", "--dir", d, "--log-pubkey", e.logPub)
		url, _ := startCmd(t, "witness", "serve", "--dir", d, "--addr", "127.0.0.1:0")
		wPubs, wURLs = append(wPubs, filepath.Join(d, "witness.pub")), append(wURLs, url)
	}
	logURL, _ := startCmd(t, "log", "serve", "--dir", e.logDir, "--addr", "127.0.0.1:0",
		"--witness", wURLs[0], "--witness", wURLs[1], "--witness-interval", "20ms")
	r := mustOK(t, "anchor", e.file, "--server", logURL, "--pubkey", e.logPub, "--pubkey-slh", e.slhPub, "--require-both",
		"--wait-witnesses", "--min-witnesses", "2", "--witness-timeout", "20s")
	if !strings.Contains(r.stdout, "proof version 3") {
		t.Errorf("anchor output: %s", r.stdout)
	}
	args := append(e.both(), "--witness-key", wPubs[0], "--witness-key", wPubs[1], "--quorum", "2")
	r = e.verify(t, args...)
	if r.code != 0 || !strings.Contains(r.stdout, "BOTH signatures verified under pinned keys") ||
		!strings.Contains(r.stdout, "WITNESSED: 2 trusted witness(es) cosigned (quorum 2 met)") {
		t.Fatalf("exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}
}

// A witnessed log that is upgraded while running: witnesses that cosigned the
// single-signed checkpoint cosign the dual one at the same tree head.
func TestUpgradedLogKeepsWitnesses(t *testing.T) {
	testutil.SkipUnderRace(t, "runs a witnessed log through an upgrade")
	e := newDualEnv(t)
	mustOK(t, "log", "init", "--dir", e.logDir)
	var wPubs, wURLs []string
	for i := 0; i < 2; i++ {
		d := filepath.Join(e.dir, "w"+string(rune('1'+i)))
		mustOK(t, "witness", "init", "--dir", d, "--log-pubkey", e.logPub)
		url, _ := startCmd(t, "witness", "serve", "--dir", d, "--addr", "127.0.0.1:0")
		wPubs, wURLs = append(wPubs, filepath.Join(d, "witness.pub")), append(wURLs, url)
	}
	serve := func() (string, func()) {
		return startCmd(t, "log", "serve", "--dir", e.logDir, "--addr", "127.0.0.1:0",
			"--witness", wURLs[0], "--witness", wURLs[1], "--witness-interval", "20ms")
	}
	logURL, stop := serve()
	mustOK(t, "anchor", e.file, "--server", logURL, "--pubkey", e.logPub, "--wait-witnesses", "--min-witnesses", "2", "--witness-timeout", "20s")
	stop()
	mustOK(t, "log", "upgrade", "--dual", "--dir", e.logDir)
	logURL, _ = serve()

	f2 := filepath.Join(e.dir, "after.txt")
	write(t, f2, "after the upgrade\n")
	mustOK(t, "anchor", f2, "--server", logURL, "--pubkey", e.logPub, "--pubkey-slh", e.slhPub, "--require-both",
		"--wait-witnesses", "--min-witnesses", "2", "--witness-timeout", "20s")
	args := []string{"--witness-key", wPubs[0], "--witness-key", wPubs[1], "--quorum", "2"}
	if r := forelock(t, append([]string{"verify", f2, f2 + ".qproof"}, append(e.both(), args...)...)...); r.code != 0 {
		t.Fatalf("post-upgrade proof: exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}
	// The pre-upgrade witnessed proof (version 2) still verifies and is single-signed.
	if r := forelock(t, append([]string{"verify", e.file, e.proofPath, "--pubkey", e.logPub}, args...)...); r.code != 0 {
		t.Fatalf("pre-upgrade proof: exit %d\n%s\n%s", r.code, r.stdout, r.err)
	}
}
