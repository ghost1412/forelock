package anchor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghost1412/forelock/pkg/hashing"
	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/proof"
)

func newLocal(t *testing.T) (LocalSubmitter, *pqsig.PublicKey) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "log")
	pk, err := log.Init(dir, "anchor-test")
	if err != nil {
		t.Fatal(err)
	}
	l, err := log.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return LocalSubmitter{Log: l}, pk
}

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFileEntry(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "doc.txt", "contract text")
	e, err := FileEntry(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if e.Type != log.TypeFile || e.Label != "" || e.Size != 13 || e.Digests != hashing.SumBytes([]byte("contract text")) {
		t.Fatalf("unexpected entry %+v", e)
	}
	if strings.Contains(fmt.Sprintf("%+v", e), "doc.txt") {
		t.Fatal("file name leaked into the entry")
	}
	if _, err := FileEntry(dir, ""); err == nil {
		t.Error("directory accepted")
	}
	if _, err := FileEntry(filepath.Join(dir, "missing"), ""); err == nil {
		t.Error("missing file accepted")
	}
}

func TestSignatureEntry(t *testing.T) {
	dir := t.TempDir()
	sig := write(t, dir, "a.sig", "SIGNATURE")
	data := write(t, dir, "a.bin", "PAYLOAD")
	e, err := SignatureEntry(sig, data, "release")
	if err != nil {
		t.Fatal(err)
	}
	if e.Type != log.TypeDetachedSignature || e.Label != "release" ||
		e.Digests != hashing.SumBytes([]byte("SIGNATURE")) ||
		e.SignedData == nil || e.SignedData.Digests != hashing.SumBytes([]byte("PAYLOAD")) || e.SignedData.Size != 7 {
		t.Fatalf("unexpected entry %+v", e)
	}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := SignatureEntry(sig, filepath.Join(dir, "none"), ""); err == nil {
		t.Error("missing data file accepted")
	}
}

func TestAnchorFileEndToEnd(t *testing.T) {
	s, pk := newLocal(t)
	p := write(t, t.TempDir(), "f", "hello")
	e, _ := FileEntry(p, "")
	bundles, err := Anchor(context.Background(), s, []log.Entry{e}, Options{TrustedKey: pk, EmbedKey: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proof.Verify(bundles[0], proof.ExpectFromEntry(e), proof.Options{TrustedKey: pk}); err != nil {
		t.Fatal(err)
	}
	if len(bundles[0].LogKey.PublicKey) == 0 {
		t.Error("key was not embedded")
	}
	bundles, err = Anchor(context.Background(), s, []log.Entry{e}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(bundles[0].LogKey.PublicKey) != 0 {
		t.Error("key embedded although not requested")
	}
}

func TestAnchorPinnedKeyMismatch(t *testing.T) {
	s, _ := newLocal(t)
	other, _ := pqsig.GenerateKey()
	e := log.Entry{Type: log.TypeFile, Artifact: log.Artifact{Digests: hashing.SumBytes(nil)}}
	if _, err := Anchor(context.Background(), s, []log.Entry{e}, Options{TrustedKey: other.Public()}); !errors.Is(err, proof.ErrKeyMismatch) {
		t.Fatalf("got %v, want ErrKeyMismatch", err)
	}
}

func TestAnchorChunksLargeBatches(t *testing.T) {
	s, pk := newLocal(t)
	n := log.MaxBatch + 5
	entries := make([]log.Entry, n)
	for i := range entries {
		entries[i] = log.Entry{Type: log.TypeFile, Artifact: log.Artifact{
			Digests: hashing.SumBytes([]byte(fmt.Sprint(i))), Size: int64(i)}}
	}
	bundles, err := Anchor(context.Background(), s, entries, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(bundles) != n {
		t.Fatalf("got %d bundles", len(bundles))
	}
	for i, b := range bundles {
		if b.LeafIndex != uint64(i) {
			t.Fatalf("bundle %d has index %d", i, b.LeafIndex)
		}
	}
	last := n - 1
	if _, err := proof.Verify(bundles[last], proof.ExpectFromEntry(entries[last]), proof.Options{TrustedKey: pk}); err != nil {
		t.Fatal(err)
	}
}

// lyingSubmitter wraps a real submitter and corrupts what it returns.
type lyingSubmitter struct {
	inner  Submitter
	mutate func(*log.Result)
}

func (l lyingSubmitter) Submit(ctx context.Context, entries []log.Entry) (*log.Result, error) {
	res, err := l.inner.Submit(ctx, entries)
	if err == nil {
		l.mutate(res)
	}
	return res, err
}

func TestAnchorDetectsLyingLog(t *testing.T) {
	e := log.Entry{Type: log.TypeFile, Artifact: log.Artifact{Digests: hashing.SumBytes([]byte("x")), Size: 1}}
	cases := map[string]func(*log.Result){
		"bad proof": func(r *log.Result) {
			r.Receipts[0].InclusionProof = append(r.Receipts[0].InclusionProof, r.Checkpoint.RootHash)
		},
		"bad signature":    func(r *log.Result) { r.Checkpoint.Signature[0] ^= 1 },
		"missing receipts": func(r *log.Result) { r.Receipts = nil },
		"wrong index":      func(r *log.Result) { r.Receipts[0].Index += 1 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s, _ := newLocal(t)
			// Pre-populate the log so that proofs are non-trivial.
			if _, err := Anchor(context.Background(), s, []log.Entry{e}, Options{}); err != nil {
				t.Fatal(err)
			}
			_, err := Anchor(context.Background(), lyingSubmitter{s, mutate}, []log.Entry{e}, Options{})
			if err == nil {
				t.Fatal("a bogus receipt was accepted")
			}
		})
	}
}

func TestCommitIsSigned(t *testing.T) {
	signed := "tree abc\nauthor a <a@b> 1 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n abc\n -----END PGP SIGNATURE-----\n\nmsg\n"
	unsigned := "tree abc\nauthor a <a@b> 1 +0000\n\ngpgsig in the message body\n"
	if !commitIsSigned([]byte(signed)) {
		t.Error("signed commit not detected")
	}
	if commitIsSigned([]byte(unsigned)) {
		t.Error("gpgsig in the message body must not count")
	}
}

func TestCheckRev(t *testing.T) {
	for _, bad := range []string{"", "-1", "--output=/tmp/x"} {
		if checkRev(bad) == nil {
			t.Errorf("checkRev(%q) accepted", bad)
		}
	}
	if err := checkRev("v1.0..HEAD"); err != nil {
		t.Error(err)
	}
}

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return strings.TrimSpace(string(gitOutput(t, dir, args...)))
}

func gitOutput(t *testing.T, dir string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

func TestGitCommits(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	gitRun(t, repo, "init", "-q")
	var hashes []string
	for i := 0; i < 3; i++ {
		write(t, repo, "f.txt", fmt.Sprint("version ", i))
		gitRun(t, repo, "add", ".")
		gitRun(t, repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", fmt.Sprint("commit ", i))
		hashes = append(hashes, gitRun(t, repo, "rev-parse", "HEAD"))
	}
	ctx := context.Background()

	entries, err := GitCommitEntries(ctx, repo, "HEAD", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("got %d entries", len(entries))
	}
	for i, e := range entries {
		if e.Type != log.TypeGitCommit || e.Metadata[MetaGitCommit] != hashes[i] || e.Metadata[MetaGitSigned] != "false" {
			t.Fatalf("entry %d: %+v", i, e)
		}
		raw := gitOutput(t, repo, "cat-file", "commit", hashes[i])
		if e.Digests != hashing.SumBytes(raw) || e.Size != int64(len(raw)) {
			t.Fatalf("entry %d does not describe the raw commit object", i)
		}
	}
	// A range selects only the newer commits.
	r, err := GitCommitEntries(ctx, repo, hashes[0]+"..HEAD", "lbl")
	if err != nil || len(r) != 2 || r[0].Metadata[MetaGitCommit] != hashes[1] || r[0].Label != "lbl" {
		t.Fatalf("range: %v %+v", err, r)
	}
	// Single-commit lookup agrees with the range result.
	one, err := GitCommitEntry(ctx, repo, "HEAD~1", "")
	if err != nil || one.Artifact != entries[1].Artifact {
		t.Fatalf("GitCommitEntry: %v", err)
	}

	for _, bad := range []string{"nonexistent-ref", "-1", "HEAD..HEAD"} {
		if _, err := GitCommitEntries(ctx, repo, bad, ""); err == nil {
			t.Errorf("range %q accepted", bad)
		}
	}
	if _, err := GitCommitEntry(ctx, repo, "nonexistent-ref", ""); err == nil {
		t.Error("unknown revision accepted")
	}
	if _, err := GitCommitEntries(ctx, t.TempDir(), "HEAD", ""); err == nil {
		t.Error("non-repository accepted")
	}

	// Anchoring the range yields verifiable bundles.
	s, pk := newLocal(t)
	bundles, err := Anchor(ctx, s, entries, Options{EmbedKey: true})
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range bundles {
		if _, err := proof.Verify(b, proof.ExpectFromEntry(entries[i]), proof.Options{TrustedKey: pk}); err != nil {
			t.Fatal(err)
		}
	}
}
