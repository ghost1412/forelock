package log

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"github.com/ghost1412/forelock/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghost1412/forelock/pkg/hashing"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

func fileEntry(content string) Entry {
	return Entry{
		Type:     TypeFile,
		Artifact: Artifact{Digests: hashing.SumBytes([]byte(content)), Size: int64(len(content))},
	}
}

func newLog(t *testing.T) (*Log, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "log")
	if _, err := Init(dir, "test-log"); err != nil {
		t.Fatal(err)
	}
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, dir
}

func TestEntryCanonicalGolden(t *testing.T) {
	e := Entry{
		Type:  TypeDetachedSignature,
		Label: "release.tar.gz.sig",
		Artifact: Artifact{
			Digests: hashing.Digests{SHA256: strings.Repeat("a", 64), SHA3256: strings.Repeat("b", 64)},
			Size:    10,
		},
		SignedData: &Artifact{
			Digests: hashing.Digests{SHA256: strings.Repeat("c", 64), SHA3256: strings.Repeat("d", 64)},
			Size:    2000,
		},
		Metadata: map[string]string{"zeta": "last", "alpha": "first"},
	}
	want := "forelock-entry-v1\n" +
		"type: detached-signature\n" +
		"label: release.tar.gz.sig\n" +
		"size: 10\n" +
		"sha256: " + strings.Repeat("a", 64) + "\n" +
		"sha3-256: " + strings.Repeat("b", 64) + "\n" +
		"signed-data-size: 2000\n" +
		"signed-data-sha256: " + strings.Repeat("c", 64) + "\n" +
		"signed-data-sha3-256: " + strings.Repeat("d", 64) + "\n" +
		"meta.alpha: first\n" +
		"meta.zeta: last\n"
	got, err := e.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("canonical form:\n%s\nwant:\n%s", got, want)
	}
}

func TestEntryValidation(t *testing.T) {
	good := fileEntry("x")
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	mut := func(f func(*Entry)) Entry {
		e := fileEntry("x")
		f(&e)
		return e
	}
	bad := map[string]Entry{
		"empty type":        mut(func(e *Entry) { e.Type = "" }),
		"uppercase type":    mut(func(e *Entry) { e.Type = "File" }),
		"short digest":      mut(func(e *Entry) { e.Digests.SHA256 = "ab" }),
		"negative size":     mut(func(e *Entry) { e.Size = -1 }),
		"newline in label":  mut(func(e *Entry) { e.Label = "a\nsize: 0" }),
		"long label":        mut(func(e *Entry) { e.Label = strings.Repeat("x", MaxLabelBytes+1) }),
		"bad utf8 label":    mut(func(e *Entry) { e.Label = "\xff" }),
		"bad meta key":      mut(func(e *Entry) { e.Metadata = map[string]string{"A b": "v"} }),
		"newline in meta":   mut(func(e *Entry) { e.Metadata = map[string]string{"k": "a\nb"} }),
		"sig without data":  mut(func(e *Entry) { e.Type = TypeDetachedSignature }),
		"data on file type": mut(func(e *Entry) { e.SignedData = &e.Artifact }),
		"too much meta": mut(func(e *Entry) {
			e.Metadata = map[string]string{}
			for i := 0; i <= MaxMetadataItems; i++ {
				e.Metadata["k"+strings.Repeat("x", i)] = "v"
			}
		}),
	}
	for name, e := range bad {
		if _, err := e.Canonical(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestCheckpointCanonicalGolden(t *testing.T) {
	c := Checkpoint{
		Origin:    "example.org/log",
		TreeSize:  7,
		RootHash:  merkle.LeafHash([]byte("r")),
		Timestamp: time.Date(2026, 12, 3, 14, 38, 5, 0, time.UTC),
	}
	got, err := c.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want := "forelock-checkpoint-v1\nexample.org/log\n7\n" + c.RootHash.String() + "\n2026-12-03T14:38:05Z\n"
	if string(got) != want {
		t.Fatalf("got %q want %q", got, want)
	}
	// A timestamp in another zone denotes the same instant and the same bytes.
	c.Timestamp = c.Timestamp.In(time.FixedZone("x", 3600))
	if got2, _ := c.Canonical(); !bytes.Equal(got, got2) {
		t.Error("canonical form depends on the time zone")
	}
	for name, mutate := range map[string]func(*Checkpoint){
		"newline in origin": func(c *Checkpoint) { c.Origin = "a\nb" },
		"empty origin":      func(c *Checkpoint) { c.Origin = "" },
		"fractional time":   func(c *Checkpoint) { c.Timestamp = c.Timestamp.Add(time.Millisecond) },
		"zero time":         func(c *Checkpoint) { c.Timestamp = time.Time{} },
	} {
		bad := c
		mutate(&bad)
		if _, err := bad.Canonical(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSignedCheckpoint(t *testing.T) {
	sk, _ := pqsig.GenerateKey()
	c := Checkpoint{Origin: "o", TreeSize: 1, RootHash: merkle.EmptyRoot(), Timestamp: time.Unix(1_800_000_000, 0).UTC()}
	sc, err := SignCheckpoint(sk, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Verify(sk.Public()); err != nil {
		t.Fatal(err)
	}
	forged := sc
	forged.TreeSize = 2
	if forged.Verify(sk.Public()) == nil {
		t.Error("changed tree size still verifies")
	}
	forged = sc
	forged.RootHash[0] ^= 1
	if forged.Verify(sk.Public()) == nil {
		t.Error("changed root still verifies")
	}
	other, _ := pqsig.GenerateKey()
	if sc.Verify(other.Public()) == nil {
		t.Error("verifies under another key")
	}
	// The signature must be bound to the checkpoint context.
	msg, _ := c.Canonical()
	raw, _ := sk.Sign(msg, nil)
	if (SignedCheckpoint{Checkpoint: c, Signature: raw}).Verify(sk.Public()) == nil {
		t.Error("signature without the checkpoint context accepted")
	}
}

func TestInitCreatesVerifiableEmptyLog(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	pk, err := Init(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir, ""); err == nil {
		t.Error("second Init in the same directory should fail")
	}
	if st, _ := os.Stat(filepath.Join(dir, FileKey)); testutil.PermsEnforced && st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", st.Mode().Perm())
	}
	rep, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Entries != 0 || rep.Checkpoints != 1 || rep.KeyFingerprint != pk.Fingerprint() {
		t.Errorf("unexpected report %+v", rep)
	}
	if !strings.HasPrefix(rep.Latest.Origin, "forelock-log/"+pk.Fingerprint()[:16]) {
		t.Errorf("default origin %q", rep.Latest.Origin)
	}
	if rep.Latest.RootHash != merkle.EmptyRoot() {
		t.Error("genesis root is not the empty root")
	}
}

func TestAppendProofsAndReopen(t *testing.T) {
	l, dir := newLog(t)
	var all []Entry
	for batch := 0; batch < 4; batch++ {
		var es []Entry
		for i := 0; i <= batch; i++ {
			es = append(es, fileEntry(strings.Repeat("x", len(all)+len(es))))
		}
		res, err := l.Append(es)
		if err != nil {
			t.Fatal(err)
		}
		if err := res.Checkpoint.Verify(mustKey(t, res.PublicKey)); err != nil {
			t.Fatal(err)
		}
		for i, r := range res.Receipts {
			if r.Index != uint64(len(all)+i) {
				t.Fatalf("index %d, want %d", r.Index, len(all)+i)
			}
			lh, _ := es[i].LeafHash()
			if err := merkle.VerifyInclusion(lh, r.Index, res.Checkpoint.TreeSize, r.InclusionProof, res.Checkpoint.RootHash); err != nil {
				t.Fatal(err)
			}
		}
		all = append(all, es...)
	}
	cp := l.Checkpoint()
	if cp.TreeSize != uint64(len(all)) {
		t.Fatalf("tree size %d, want %d", cp.TreeSize, len(all))
	}
	// Proof and consistency endpoints.
	res, err := l.Proof(3)
	if err != nil {
		t.Fatal(err)
	}
	lh, _ := all[3].LeafHash()
	if err := merkle.VerifyInclusion(lh, 3, cp.TreeSize, res.Receipts[0].InclusionProof, cp.RootHash); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Proof(cp.TreeSize); err == nil {
		t.Error("proof for a nonexistent index should fail")
	}
	if _, err := l.Consistency(3, cp.TreeSize+1); err == nil {
		t.Error("consistency beyond the tree should fail")
	}
	if _, err := l.Consistency(3, cp.TreeSize); err != nil {
		t.Error(err)
	}

	// Reopening yields the same state.
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if got := l2.Checkpoint(); got.RootHash != cp.RootHash || got.TreeSize != cp.TreeSize {
		t.Fatal("state changed across reopen")
	}
	if _, err := l2.Append([]Entry{fileEntry("after reopen")}); err != nil {
		t.Fatal(err)
	}
	rep, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Entries != uint64(len(all))+1 || rep.Checkpoints != 6 {
		t.Errorf("report %+v", rep)
	}
}

func mustKey(t *testing.T, raw []byte) *pqsig.PublicKey {
	t.Helper()
	pk, err := pqsig.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func TestAppendRejectsBadInput(t *testing.T) {
	l, dir := newLog(t)
	if _, err := l.Append(nil); err == nil {
		t.Error("empty batch accepted")
	}
	bad := fileEntry("x")
	bad.Label = "a\nb"
	if _, err := l.Append([]Entry{fileEntry("ok"), bad}); err == nil {
		t.Error("invalid entry accepted")
	}
	if _, err := l.Append(make([]Entry, MaxBatch+1)); err == nil {
		t.Error("oversized batch accepted")
	}
	// A rejected batch must leave nothing behind.
	if rep, err := Verify(dir); err != nil || rep.Entries != 0 {
		t.Fatalf("rejected batch left state behind: %+v %v", rep, err)
	}
}

func TestTimestampsAreMonotonic(t *testing.T) {
	l, _ := newLog(t)
	base := time.Now().Add(time.Hour)
	l.now = func() time.Time { return base }
	r1, _ := l.Append([]Entry{fileEntry("a")})
	l.now = func() time.Time { return base.Add(-30 * time.Minute) } // clock steps back
	r2, err := l.Append([]Entry{fileEntry("b")})
	if err != nil {
		t.Fatal(err)
	}
	if r2.Checkpoint.Timestamp.Before(r1.Checkpoint.Timestamp) {
		t.Fatal("checkpoint timestamp went backwards")
	}
}

func TestConcurrentAppends(t *testing.T) {
	l, dir := newLog(t)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.Append([]Entry{fileEntry(strings.Repeat("c", i))}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if rep, err := Verify(dir); err != nil || rep.Entries != 16 {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestCrashRecovery(t *testing.T) {
	l, dir := newLog(t)
	if _, err := l.Append([]Entry{fileEntry("one")}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	// A torn write: half a line at the end of both files.
	for _, name := range []string{FileEntries, FileCheckpoints} {
		f, _ := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_APPEND, 0)
		f.WriteString(`{"type":"fi`)
		f.Close()
	}
	if _, err := Verify(dir); err == nil {
		t.Error("Verify should flag a torn tail")
	}
	l, err := Open(dir)
	if err != nil {
		t.Fatalf("Open should repair a torn tail: %v", err)
	}
	if _, err := l.Append([]Entry{fileEntry("two")}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if rep, err := Verify(dir); err != nil || rep.Entries != 2 {
		t.Fatalf("after repair: %+v %v", rep, err)
	}

	// Crash after the entries were synced but before the checkpoint was
	// written: simulate by appending a valid entry line by hand.
	line, _ := jsonLine(fileEntry("three"))
	f, _ := os.OpenFile(filepath.Join(dir, FileEntries), os.O_WRONLY|os.O_APPEND, 0)
	f.Write(line)
	f.Close()
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "not covered") {
		t.Errorf("Verify should report an uncovered entry, got %v", err)
	}
	l, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if cp := l.Checkpoint(); cp.TreeSize != 3 {
		t.Fatalf("Open did not catch up: tree size %d", cp.TreeSize)
	}
	if _, err := Verify(dir); err != nil {
		t.Fatal(err)
	}
}

// jsonLine returns v as one newline-terminated JSON line.
func jsonLine(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	return append(b, '\n'), err
}

func TestVerifyDetectsTampering(t *testing.T) {
	setup := func(t *testing.T) string {
		l, dir := newLog(t)
		for _, c := range []string{"a", "bb", "ccc", "dddd", "eeeee"} {
			if _, err := l.Append([]Entry{fileEntry(c)}); err != nil {
				t.Fatal(err)
			}
		}
		l.Close()
		if _, err := Verify(dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	edit := func(t *testing.T, dir, name string, f func(lines []string) []string) {
		p := filepath.Join(dir, name)
		data, _ := os.ReadFile(p)
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		out := strings.Join(f(lines), "\n") + "\n"
		if err := os.WriteFile(p, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tests := map[string]func(t *testing.T, dir string){
		"modified entry": func(t *testing.T, dir string) {
			edit(t, dir, FileEntries, func(l []string) []string {
				e := fileEntry("EVIL")
				b, _ := jsonLine(e)
				l[1] = strings.TrimSuffix(string(b), "\n")
				return l
			})
		},
		"deleted entry": func(t *testing.T, dir string) {
			edit(t, dir, FileEntries, func(l []string) []string { return append(l[:1], l[2:]...) })
		},
		"reordered entries": func(t *testing.T, dir string) {
			edit(t, dir, FileEntries, func(l []string) []string { l[0], l[1] = l[1], l[0]; return l })
		},
		"swapped checkpoints": func(t *testing.T, dir string) {
			edit(t, dir, FileCheckpoints, func(l []string) []string { l[2], l[3] = l[3], l[2]; return l })
		},
		"truncated checkpoints": func(t *testing.T, dir string) {
			edit(t, dir, FileCheckpoints, func(l []string) []string { return l[:len(l)-1] })
		},
		"checkpoint signed by another key": func(t *testing.T, dir string) {
			other, _ := pqsig.GenerateKey()
			cfg, _ := readConfig(dir)
			rep, _ := Verify(dir)
			cp := rep.Latest
			cp.Origin = cfg.Origin
			forged, _ := SignCheckpoint(other, cp.Checkpoint)
			b, _ := jsonLine(forged)
			edit(t, dir, FileCheckpoints, func(l []string) []string {
				l[len(l)-1] = strings.TrimSuffix(string(b), "\n")
				return l
			})
		},
		"swapped public key": func(t *testing.T, dir string) {
			other, _ := pqsig.GenerateKey()
			os.Remove(filepath.Join(dir, FilePub))
			if err := pqsig.WritePublicKeyFile(filepath.Join(dir, FilePub), other.Public()); err != nil {
				t.Fatal(err)
			}
		},
		"garbage line": func(t *testing.T, dir string) {
			edit(t, dir, FileEntries, func(l []string) []string { l[2] = "not json"; return l })
		},
	}
	for name, tamper := range tests {
		t.Run(name, func(t *testing.T) {
			dir := setup(t)
			tamper(t, dir)
			if _, err := Verify(dir); err == nil {
				t.Fatal("tampering was not detected")
			}
		})
	}
}

func TestOpenRefusesInconsistentLog(t *testing.T) {
	l, dir := newLog(t)
	l.Append([]Entry{fileEntry("a"), fileEntry("b")})
	l.Close()
	p := filepath.Join(dir, FileEntries)
	data, _ := os.ReadFile(p)
	lines := strings.SplitAfter(string(data), "\n")
	b, _ := jsonLine(fileEntry("forged"))
	lines[0] = string(b)
	os.WriteFile(p, []byte(strings.Join(lines, "")), 0o644)
	if _, err := Open(dir); err == nil {
		t.Fatal("Open accepted a log whose entries do not match the checkpoint")
	}
	if _, err := Open(filepath.Join(dir, "nope")); err == nil {
		t.Fatal("Open of a missing log should fail")
	}
}

func TestEntryFileHasHexDigests(t *testing.T) {
	l, dir := newLog(t)
	e := fileEntry("hello")
	if _, err := l.Append([]Entry{e}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, FileEntries))
	if !strings.Contains(string(data), e.Digests.SHA256) || !strings.Contains(string(data), e.Digests.SHA3256) {
		t.Fatal("entry file lacks the digests")
	}
	if _, err := hex.DecodeString(e.Digests.SHA256); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "hello") {
		t.Fatal("raw content must never be stored")
	}
}
