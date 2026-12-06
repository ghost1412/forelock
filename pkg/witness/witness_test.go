package witness

import (
	"errors"
	"fmt"
	"github.com/ghost1412/forelock/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

var t0 = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// fakeLog is a minimal log: a Merkle tree and a signing key.
type fakeLog struct {
	sk     *pqsig.PrivateKey
	origin string
	tree   merkle.Tree
}

func newFakeLog(t *testing.T) *fakeLog {
	t.Helper()
	sk, err := pqsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return &fakeLog{sk: sk, origin: "test-log/one"}
}

func (f *fakeLog) grow(seed string, n int) {
	for i := 0; i < n; i++ {
		f.tree.Append(merkle.LeafHash([]byte(fmt.Sprintf("%s-%d", seed, f.tree.Size()))))
	}
}

func (f *fakeLog) cp(t *testing.T, ts time.Time) log.SignedCheckpoint {
	t.Helper()
	root, err := f.tree.Root(f.tree.Size())
	if err != nil {
		t.Fatal(err)
	}
	cp, err := log.SignCheckpoint(f.sk, log.Checkpoint{Origin: f.origin, TreeSize: f.tree.Size(), RootHash: root, Timestamp: ts})
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

// request builds a request for the current head, with a consistency proof
// from size `from` (0 means no proof).
func (f *fakeLog) request(t *testing.T, ts time.Time, from uint64) CosignRequest {
	t.Helper()
	req := CosignRequest{Checkpoint: f.cp(t, ts), ConsistencyProof: []merkle.Hash{}}
	if from > 0 && from < f.tree.Size() {
		p, err := f.tree.ConsistencyProof(from, f.tree.Size())
		if err != nil {
			t.Fatal(err)
		}
		req.ConsistencyProof = p
	}
	return req
}

func newWitness(t *testing.T, f *fakeLog, now func() time.Time) (*Witness, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "w")
	if _, err := Init(dir, f.sk.Public(), ""); err != nil {
		t.Fatal(err)
	}
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	w.now = now
	return w, dir
}

func fixedNow(ts time.Time) func() time.Time { return func() time.Time { return ts } }

func TestCosignHappyPathAndPersistence(t *testing.T) {
	f := newFakeLog(t)
	now := t0
	w, dir := newWitness(t, f, func() time.Time { return now })

	f.grow("a", 3)
	c1, err := w.Cosign(f.request(t, t0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := c1.Verify(f.cp(t, t0).Checkpoint, w.PublicKey()); err != nil {
		t.Fatalf("cosignature does not verify: %v", err)
	}
	if !c1.Timestamp.Equal(t0) {
		t.Errorf("witness timestamp %v, want its own clock %v", c1.Timestamp, t0)
	}

	now = t0.Add(time.Minute)
	f.grow("b", 4)
	c2, err := w.Cosign(f.request(t, t0.Add(time.Minute), 3))
	if err != nil {
		t.Fatal(err)
	}
	if !c2.Timestamp.Equal(now) {
		t.Errorf("second cosignature time %v, want %v", c2.Timestamp, now)
	}

	// State survives a restart and the witness keeps refusing stale input.
	w.Close()
	w2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w2.Close() })
	if got := w2.Snapshot().State; got == nil || got.Checkpoint.TreeSize != 7 {
		t.Fatalf("state after reopen = %+v, want tree size 7", got)
	}
	old := newFakeLog(t) // unrelated key: invalid
	old.grow("x", 1)
	if _, err := w2.Cosign(old.request(t, t0, 0)); !errors.Is(err, ErrInvalid) {
		t.Errorf("foreign log key: err %v, want ErrInvalid", err)
	}
}

func TestSameSizeIsIdempotent(t *testing.T) {
	f := newFakeLog(t)
	now := t0
	w, _ := newWitness(t, f, func() time.Time { return now })
	f.grow("a", 2)
	c1, err := w.Cosign(f.request(t, t0, 0))
	if err != nil {
		t.Fatal(err)
	}
	now = t0.Add(time.Hour)
	c2, err := w.Cosign(f.request(t, t0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !c2.Timestamp.Equal(c1.Timestamp) || string(c2.Signature) != string(c1.Signature) {
		t.Error("re-cosigning the same head must return the stored cosignature (earliest observation)")
	}
}

func TestRefusesStale(t *testing.T) {
	f := newFakeLog(t)
	w, _ := newWitness(t, f, fixedNow(t0))
	f.grow("a", 2)
	old := f.request(t, t0, 0)
	if _, err := w.Cosign(old); err != nil {
		t.Fatal(err)
	}
	f.grow("a", 2)
	if _, err := w.Cosign(f.request(t, t0, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Cosign(old); !errors.Is(err, ErrStale) {
		t.Fatalf("err %v, want ErrStale", err)
	}
}

// A split view: the same key signs two histories that agree up to size 2 and
// then diverge. The witness that followed one branch must refuse the other.
func TestRefusesSplitView(t *testing.T) {
	f := newFakeLog(t)
	w, _ := newWitness(t, f, fixedNow(t0))
	f.grow("shared", 2)
	if _, err := w.Cosign(f.request(t, t0, 0)); err != nil {
		t.Fatal(err)
	}

	evil := &fakeLog{sk: f.sk, origin: f.origin, tree: cloneTree(&f.tree)}

	f.grow("honest", 3)
	if _, err := w.Cosign(f.request(t, t0, 2)); err != nil {
		t.Fatal(err)
	}

	// Forked branch of larger size with a proof computed from its own tree.
	evil.grow("evil", 5)
	_, err := w.Cosign(evil.request(t, t0.Add(time.Second), 2))
	if !errors.Is(err, ErrInconsistent) {
		t.Fatalf("fork of size %d accepted or wrong error: %v", evil.tree.Size(), err)
	}

	// Same size as already cosigned but a different root.
	fork := &fakeLog{sk: f.sk, origin: f.origin}
	fork.grow("other", int(f.tree.Size()))
	if _, err := w.Cosign(fork.request(t, t0, 0)); !errors.Is(err, ErrInconsistent) {
		t.Fatalf("same-size fork: err %v, want ErrInconsistent", err)
	}

	// A valid proof for the wrong tree is rejected too: reuse the honest proof.
	f.grow("honest2", 2)
	bad := f.request(t, t0, 5)
	bad.ConsistencyProof = append([]merkle.Hash{{1}}, bad.ConsistencyProof...)
	if _, err := w.Cosign(bad); !errors.Is(err, ErrInconsistent) {
		t.Fatalf("garbled proof: err %v, want ErrInconsistent", err)
	}
	// Missing proof.
	bad.ConsistencyProof = nil
	if _, err := w.Cosign(bad); !errors.Is(err, ErrInconsistent) {
		t.Fatalf("missing proof: err %v, want ErrInconsistent", err)
	}
	// The honest extension still works afterwards: refusals do not damage state.
	if _, err := w.Cosign(f.request(t, t0, 5)); err != nil {
		t.Fatalf("honest extension after refusals: %v", err)
	}
}

func cloneTree(src *merkle.Tree) merkle.Tree {
	var t merkle.Tree
	for i := uint64(0); i < src.Size(); i++ {
		h, _ := src.LeafHashAt(i)
		t.Append(h)
	}
	return t
}

func TestRefusesBackdatedAndFutureTimestamps(t *testing.T) {
	f := newFakeLog(t)
	w, _ := newWitness(t, f, fixedNow(t0))
	f.grow("a", 2)
	if _, err := w.Cosign(f.request(t, t0, 0)); err != nil {
		t.Fatal(err)
	}
	f.grow("a", 1)
	if _, err := w.Cosign(f.request(t, t0.Add(-time.Hour), 2)); !errors.Is(err, ErrInconsistent) {
		t.Errorf("backdated checkpoint: err %v, want ErrInconsistent", err)
	}
	if _, err := w.Cosign(f.request(t, t0.Add(DefaultMaxSkew+time.Minute), 2)); !errors.Is(err, ErrClock) {
		t.Errorf("future checkpoint: err %v, want ErrClock", err)
	}
	if _, err := w.Cosign(f.request(t, t0.Add(time.Second), 2)); err != nil {
		t.Errorf("slightly newer checkpoint refused: %v", err)
	}
}

func TestRefusesOtherOriginAndBadSignature(t *testing.T) {
	f := newFakeLog(t)
	w, _ := newWitness(t, f, fixedNow(t0))
	f.grow("a", 2)
	if _, err := w.Cosign(f.request(t, t0, 0)); err != nil {
		t.Fatal(err)
	}
	// Same key, different origin: the witness follows one origin only.
	other := &fakeLog{sk: f.sk, origin: "test-log/two"}
	other.grow("a", 3)
	if _, err := w.Cosign(other.request(t, t0, 0)); !errors.Is(err, ErrInvalid) {
		t.Errorf("other origin: err %v, want ErrInvalid", err)
	}
	f.grow("a", 1)
	req := f.request(t, t0, 2)
	req.Checkpoint.Signature[0] ^= 1
	if _, err := w.Cosign(req); !errors.Is(err, ErrInvalid) {
		t.Errorf("tampered log signature: err %v, want ErrInvalid", err)
	}
	req = f.request(t, t0, 2)
	req.Checkpoint.TreeSize++ // signature no longer matches
	if _, err := w.Cosign(req); !errors.Is(err, ErrInvalid) {
		t.Errorf("tampered tree size: err %v, want ErrInvalid", err)
	}
}

func TestConfiguredOriginIsEnforced(t *testing.T) {
	f := newFakeLog(t)
	dir := filepath.Join(t.TempDir(), "w")
	if _, err := Init(dir, f.sk.Public(), "wanted/origin"); err != nil {
		t.Fatal(err)
	}
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	w.now = fixedNow(t0)
	f.grow("a", 1)
	if _, err := w.Cosign(f.request(t, t0, 0)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err %v, want ErrInvalid", err)
	}
	if _, err := Init(dir, f.sk.Public(), ""); err == nil {
		t.Error("Init over an existing witness must fail")
	}
}

func TestEmptyTreeRules(t *testing.T) {
	f := newFakeLog(t)
	w, _ := newWitness(t, f, fixedNow(t0))
	if _, err := w.Cosign(f.request(t, t0, 0)); err != nil {
		t.Fatalf("empty tree: %v", err)
	}
	f.grow("a", 3)
	if _, err := w.Cosign(f.request(t, t0, 0)); err != nil {
		t.Fatalf("growth from the empty tree: %v", err)
	}
	// Non-empty proof after an empty state is malformed.
	f.grow("a", 1)
	req := f.request(t, t0, 3)
	w2, _ := newWitness(t, f, fixedNow(t0))
	if _, err := w2.Cosign(req); !errors.Is(err, ErrInvalid) {
		t.Errorf("proof with no state: err %v, want ErrInvalid", err)
	}
}

func TestTamperedStateFileIsRejected(t *testing.T) {
	f := newFakeLog(t)
	w, dir := newWitness(t, f, fixedNow(t0))
	f.grow("a", 2)
	if _, err := w.Cosign(f.request(t, t0, 0)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileState)
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), `"tree_size":2`, `"tree_size":1`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	w.Close() // so the failure below is about the state, not the lock
	if _, err := Open(dir); err == nil || errors.Is(err, ErrLocked) {
		t.Fatalf("tampered state.json: %v", err)
	}
	// A state signed for a different log key is rejected as well.
	other := newFakeLog(t)
	other.grow("z", 1)
	dir2 := filepath.Join(t.TempDir(), "w2")
	if _, err := Init(dir2, f.sk.Public(), ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, FileState), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir2); err == nil {
		t.Fatal("state cosigned by another witness key accepted")
	}
}

func TestStateFileIsWrittenPrivateAndAtomically(t *testing.T) {
	f := newFakeLog(t)
	w, dir := newWitness(t, f, fixedNow(t0))
	f.grow("a", 2)
	if _, err := w.Cosign(f.request(t, t0, 0)); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("leftover temporary file %s", e.Name())
		}
	}
	st, err := os.Stat(filepath.Join(dir, FileState))
	if err != nil {
		t.Fatal(err)
	}
	if testutil.PermsEnforced && st.Mode().Perm() != 0o600 {
		t.Errorf("state mode %v, want 0600", st.Mode().Perm())
	}
}
