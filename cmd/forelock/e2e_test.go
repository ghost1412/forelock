package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer safe for concurrent use.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type result struct {
	code        int
	stdout, err string
}

// forelock runs one CLI invocation in-process.
func forelock(t *testing.T, args ...string) result {
	t.Helper()
	return forelockCtx(t, context.Background(), args...)
}

func forelockCtx(t *testing.T, ctx context.Context, args ...string) result {
	t.Helper()
	var out, errb syncBuffer
	code := run(ctx, args, &out, &errb)
	return result{code, out.String(), errb.String()}
}

func mustOK(t *testing.T, args ...string) result {
	t.Helper()
	r := forelock(t, args...)
	if r.code != 0 {
		t.Fatalf("forelock %s: exit %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), r.code, r.stdout, r.err)
	}
	return r
}

func mustFail(t *testing.T, args ...string) result {
	t.Helper()
	r := forelock(t, args...)
	if r.code != 1 {
		t.Fatalf("forelock %s: exit %d, want 1\nstdout: %s\nstderr: %s", strings.Join(args, " "), r.code, r.stdout, r.err)
	}
	return r
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// editProof rewrites a .qproof file by applying f to its decoded JSON.
func editProof(t *testing.T, path string, f func(m map[string]any)) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	out, _ := json.MarshalIndent(m, "", "  ")
	write(t, path, string(out))
}

func sub(m map[string]any, key string) map[string]any { return m[key].(map[string]any) }

// flipFirst changes the first character of a base64 or hex string.
func flipFirst(s string) string {
	if s[0] == 'A' {
		return "B" + s[1:]
	}
	return "A" + s[1:]
}

func TestEndToEndFile(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	pub := filepath.Join(logDir, "log.pub")
	file := filepath.Join(dir, "contract.txt")
	write(t, file, "I agree to pay 100 coins.\n")

	mustOK(t, "log", "init", "--dir", logDir)
	r := mustOK(t, "anchor", file, "--dir", logDir, "--pubkey", pub)
	proofPath := file + ".qproof"
	if _, err := os.Stat(proofPath); err != nil {
		t.Fatalf("proof not written: %v\n%s", err, r.stdout)
	}
	if strings.Contains(r.stdout, "Note: the log key was not pinned") {
		t.Error("pinned anchoring should not print the pinning note")
	}

	// A raw file name must not be in the proof (privacy), content neither.
	raw, _ := os.ReadFile(proofPath)
	if strings.Contains(string(raw), "contract") || strings.Contains(string(raw), "100 coins") {
		t.Error("proof leaks file name or content")
	}

	t.Run("valid with pinned key", func(t *testing.T) {
		r := mustOK(t, "verify", file, proofPath, "--pubkey", pub)
		if !strings.HasPrefix(r.stdout, "VALID") || strings.Contains(r.err, "WARNING") {
			t.Fatalf("stdout=%q stderr=%q", r.stdout, r.err)
		}
	})

	t.Run("valid with embedded key warns loudly", func(t *testing.T) {
		r := mustOK(t, "verify", file, proofPath)
		if !strings.Contains(r.err, "WARNING") || !strings.Contains(r.err, "NOT independently verified") ||
			!strings.Contains(r.stdout, "NOT PINNED") {
			t.Fatalf("missing warning: stdout=%q stderr=%q", r.stdout, r.err)
		}
	})

	t.Run("flags may follow positionals", func(t *testing.T) {
		mustOK(t, "verify", "--pubkey", pub, file, proofPath)
	})

	t.Run("tampered file", func(t *testing.T) {
		bad := filepath.Join(dir, "bad.txt")
		write(t, bad, "I agree to pay 900 coins.\n")
		r := mustFail(t, "verify", bad, proofPath, "--pubkey", pub)
		if !strings.Contains(r.err, "FAILED") {
			t.Fatal(r.err)
		}
	})

	tamper := map[string]func(m map[string]any){
		"entry digest": func(m map[string]any) {
			d := sub(sub(m, "entry"), "digests")
			d["sha256"] = flipFirst(d["sha256"].(string))
		},
		"entry sha3 digest": func(m map[string]any) {
			d := sub(sub(m, "entry"), "digests")
			d["sha3-256"] = strings.Repeat("0", 64)
		},
		"entry label": func(m map[string]any) { sub(m, "entry")["label"] = "forged" },
		"leaf index":  func(m map[string]any) { m["leaf_index"] = float64(5) },
		"forged checkpoint root": func(m map[string]any) {
			c := sub(m, "checkpoint")
			c["root_hash"] = strings.Repeat("ab", 32)
		},
		"forged tree size": func(m map[string]any) { sub(m, "checkpoint")["tree_size"] = float64(99) },
		"forged timestamp": func(m map[string]any) { sub(m, "checkpoint")["timestamp"] = "2001-01-01T00:00:00Z" },
		"modified signature": func(m map[string]any) {
			c := sub(m, "checkpoint")
			c["signature"] = flipFirst(c["signature"].(string))
		},
		"fingerprint": func(m map[string]any) { sub(m, "log_key")["fingerprint"] = strings.Repeat("0", 64) },
		"version":     func(m map[string]any) { m["version"] = float64(3) },
		"extra field": func(m map[string]any) { m["extra"] = true },
	}
	for name, f := range tamper {
		t.Run("tampered proof: "+name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "x.qproof")
			write(t, p, string(raw))
			editProof(t, p, f)
			// Fails both with the pinned key and with the embedded key.
			mustFail(t, "verify", file, p, "--pubkey", pub)
			mustFail(t, "verify", file, p)
		})
	}

	t.Run("garbage proof", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "x.qproof")
		write(t, p, "{not json")
		mustFail(t, "verify", file, p, "--pubkey", pub)
		mustFail(t, "verify", file, filepath.Join(dir, "missing.qproof"), "--pubkey", pub)
	})

	t.Run("wrong pubkey", func(t *testing.T) {
		other := filepath.Join(dir, "other")
		mustOK(t, "log", "init", "--dir", other)
		r := mustFail(t, "verify", file, proofPath, "--pubkey", filepath.Join(other, "log.pub"))
		if !strings.Contains(r.err, "different log") {
			t.Fatal(r.err)
		}
		mustFail(t, "verify", file, proofPath, "--pubkey", filepath.Join(dir, "nonexistent.pub"))
	})

	t.Run("attacker's own log with embedded key fails once the key is pinned", func(t *testing.T) {
		evil := filepath.Join(dir, "evil")
		fake := filepath.Join(dir, "fake.txt")
		write(t, fake, "fabricated evidence")
		mustOK(t, "log", "init", "--dir", evil)
		mustOK(t, "anchor", fake, "--dir", evil)
		r := mustOK(t, "verify", fake, fake+".qproof") // looks fine without a pinned key...
		if !strings.Contains(r.err, "WARNING") {
			t.Fatal("no warning")
		}
		mustFail(t, "verify", fake, fake+".qproof", "--pubkey", pub) // ...but not against the real key
	})

	t.Run("proof of another file", func(t *testing.T) {
		other := filepath.Join(dir, "other.txt")
		write(t, other, "something else")
		mustOK(t, "anchor", other, "--dir", logDir)
		mustFail(t, "verify", file, other+".qproof", "--pubkey", pub)
	})

	t.Run("old proofs stay valid as the log grows", func(t *testing.T) {
		mustOK(t, "verify", file, proofPath, "--pubkey", pub)
		mustOK(t, "log", "verify", "--dir", logDir)
	})
}

func TestEndToEndDetachedSignature(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	pub := filepath.Join(logDir, "log.pub")
	data, sig := filepath.Join(dir, "release.tar.gz"), filepath.Join(dir, "release.tar.gz.sig")
	write(t, data, "release payload")
	write(t, sig, "-----BEGIN PGP SIGNATURE-----\nfake but opaque\n-----END PGP SIGNATURE-----\n")

	mustOK(t, "log", "init", "--dir", logDir)
	r := mustOK(t, "anchor", "--sig", sig, "--data", data, "--dir", logDir)
	proofPath := sig + ".qproof"
	if !strings.Contains(r.stdout, "signed data sha256") {
		t.Fatalf("both digests should be reported:\n%s", r.stdout)
	}
	raw, _ := os.ReadFile(proofPath)
	if !strings.Contains(string(raw), `"type": "detached-signature"`) || !strings.Contains(string(raw), "signed_data") {
		t.Fatalf("unexpected proof:\n%s", raw)
	}

	mustOK(t, "verify", "--sig", sig, "--data", data, proofPath, "--pubkey", pub)

	t.Run("modified signature", func(t *testing.T) {
		bad := filepath.Join(dir, "bad.sig")
		write(t, bad, "-----BEGIN PGP SIGNATURE-----\nfake but opaqUe\n-----END PGP SIGNATURE-----\n")
		mustFail(t, "verify", "--sig", bad, "--data", data, proofPath, "--pubkey", pub)
	})
	t.Run("modified data", func(t *testing.T) {
		bad := filepath.Join(dir, "bad.bin")
		write(t, bad, "release payloaD")
		mustFail(t, "verify", "--sig", sig, "--data", bad, proofPath, "--pubkey", pub)
	})
	t.Run("a signature proof is not a file proof", func(t *testing.T) {
		mustFail(t, "verify", sig, proofPath, "--pubkey", pub)
		mustFail(t, "verify", data, proofPath, "--pubkey", pub)
	})
	t.Run("tampered signed-data digest in proof", func(t *testing.T) {
		p := filepath.Join(dir, "t.qproof")
		write(t, p, string(raw))
		editProof(t, p, func(m map[string]any) {
			d := sub(sub(sub(m, "entry"), "signed_data"), "digests")
			d["sha3-256"] = strings.Repeat("1", 64)
		})
		mustFail(t, "verify", "--sig", sig, "--data", data, p, "--pubkey", pub)
	})
	t.Run("usage", func(t *testing.T) {
		if r := forelock(t, "anchor", "--sig", sig, "--dir", logDir); r.code != 2 {
			t.Errorf("--sig without --data: exit %d", r.code)
		}
		if r := forelock(t, "verify", "--data", data, proofPath); r.code != 2 {
			t.Errorf("--data without --sig: exit %d", r.code)
		}
	})
}

func TestEndToEndGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	logDir := filepath.Join(dir, "log")
	pub := filepath.Join(logDir, "log.pub")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@example.com",
			"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	var commits []string
	for i := 0; i < 3; i++ {
		write(t, filepath.Join(repo, "f"), fmt.Sprint("v", i))
		git("add", ".")
		git("commit", "-q", "-m", fmt.Sprint("c", i))
		commits = append(commits, git("rev-parse", "HEAD"))
	}

	mustOK(t, "log", "init", "--dir", logDir)
	proofs := filepath.Join(dir, "proofs")
	r := mustOK(t, "anchor", "--git", "HEAD", "--repo", repo, "--out-dir", proofs, "--dir", logDir, "--pubkey", pub)
	if !strings.Contains(r.stdout, "Anchored 3 git commit(s)") {
		t.Fatal(r.stdout)
	}
	for _, c := range commits {
		if _, err := os.Stat(filepath.Join(proofs, c+".qproof")); err != nil {
			t.Fatal(err)
		}
		mustOK(t, "verify", "--git", c, "--repo", repo, filepath.Join(proofs, c+".qproof"), "--pubkey", pub)
	}
	// Short revisions resolve to the same commit.
	mustOK(t, "verify", "--git", "HEAD~1", "--repo", repo, filepath.Join(proofs, commits[1]+".qproof"), "--pubkey", pub)

	t.Run("proof for a different commit", func(t *testing.T) {
		mustFail(t, "verify", "--git", commits[0], "--repo", repo, filepath.Join(proofs, commits[1]+".qproof"), "--pubkey", pub)
	})
	t.Run("rewritten history", func(t *testing.T) {
		// Amending produces a new commit object, which has no proof.
		git("commit", "-q", "--amend", "-m", "rewritten")
		mustFail(t, "verify", "--git", "HEAD", "--repo", repo, filepath.Join(proofs, commits[2]+".qproof"), "--pubkey", pub)
	})
	t.Run("range", func(t *testing.T) {
		out2 := filepath.Join(dir, "proofs2")
		mustOK(t, "anchor", "--git", commits[0]+"..HEAD~0", "--repo", repo, "--out-dir", out2, "--dir", logDir)
		entries, _ := os.ReadDir(out2)
		if len(entries) != 2 {
			t.Fatalf("got %d proofs, want 2", len(entries))
		}
	})
	t.Run("errors", func(t *testing.T) {
		mustFail(t, "anchor", "--git", "no-such-ref", "--repo", repo, "--dir", logDir)
		if r := forelock(t, "anchor", "--git", "HEAD", "somefile", "--repo", repo, "--dir", logDir); r.code != 2 {
			t.Errorf("--git with a file: exit %d", r.code)
		}
		mustFail(t, "anchor", "--git", "HEAD", "--repo", repo, "--out-dir", proofs, "--dir", logDir) // would overwrite
	})
}

func TestLogVerifyCommand(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	mustOK(t, "log", "init", "--dir", logDir, "--origin", "example.org/test")
	for i := 0; i < 5; i++ {
		f := filepath.Join(dir, fmt.Sprint("f", i))
		write(t, f, fmt.Sprint("content ", i))
		mustOK(t, "anchor", f, "--dir", logDir)
	}
	r := mustOK(t, "log", "verify", "--dir", logDir)
	if !strings.Contains(r.stdout, "entries:     5") || !strings.Contains(r.stdout, "checkpoints: 6") {
		t.Fatalf("unexpected output:\n%s", r.stdout)
	}

	// Rewriting history in the entries file must be detected.
	p := filepath.Join(logDir, "entries.jsonl")
	data, _ := os.ReadFile(p)
	re := regexp.MustCompile(`"size":\d+`)
	tampered := re.ReplaceAllString(string(data), `"size":1`)
	if tampered == string(data) {
		t.Fatal("test bug: nothing was tampered")
	}
	write(t, p, tampered)
	r = mustFail(t, "log", "verify", "--dir", logDir)
	if !strings.Contains(r.err, "NOT intact") {
		t.Fatal(r.err)
	}
	// And a log that fails verification must refuse to accept more entries.
	f := filepath.Join(dir, "later")
	write(t, f, "later")
	mustFail(t, "anchor", f, "--dir", logDir)

	mustFail(t, "log", "verify", "--dir", filepath.Join(dir, "nope"))
}

func TestAnchorSafety(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	f := filepath.Join(dir, "f")
	write(t, f, "data")
	mustOK(t, "log", "init", "--dir", logDir)
	mustFail(t, "log", "init", "--dir", logDir) // never clobber an existing log

	mustOK(t, "anchor", f, "--dir", logDir)
	r := mustFail(t, "anchor", f, "--dir", logDir)
	if !strings.Contains(r.err, "already exists") {
		t.Fatal(r.err)
	}
	mustOK(t, "anchor", f, "--dir", logDir, "--force")
	mustOK(t, "anchor", f, "--dir", logDir, "--out", filepath.Join(dir, "elsewhere.qproof"), "--label", "my label", "--no-embed-key")

	// Without an embedded key, verification needs --pubkey.
	pub := filepath.Join(logDir, "log.pub")
	mustFail(t, "verify", f, filepath.Join(dir, "elsewhere.qproof"))
	r = mustOK(t, "verify", f, filepath.Join(dir, "elsewhere.qproof"), "--pubkey", pub)
	if !strings.Contains(r.stdout, "my label") {
		t.Errorf("label missing from output:\n%s", r.stdout)
	}

	// Anchoring with a pinned key that is not the log's key must fail.
	other := filepath.Join(dir, "other")
	mustOK(t, "log", "init", "--dir", other)
	mustFail(t, "anchor", f, "--dir", logDir, "--force", "--pubkey", filepath.Join(other, "log.pub"))

	mustFail(t, "anchor", filepath.Join(dir, "missing"), "--dir", logDir)
	mustFail(t, "anchor", dir, "--dir", logDir) // a directory is not a file
	mustFail(t, "anchor", f, "--dir", filepath.Join(dir, "no-such-log"))
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"bogus"},
		{"log"},
		{"log", "bogus"},
		{"log", "init", "extra"},
		{"anchor"},
		{"anchor", "a", "b"},
		{"anchor", "a", "--dir", "x", "--server", "http://x"},
		{"verify"},
		{"verify", "only-one"},
		{"verify", "--nope"},
		{"anchor", "--nope"},
	} {
		if r := forelock(t, args...); r.code != 2 {
			t.Errorf("forelock %v: exit %d, want 2 (stderr %q)", args, r.code, r.err)
		}
	}
	for _, args := range [][]string{{"help"}, {"version"}, {"anchor", "-h"}, {"verify", "-h"}, {"log", "init", "-h"}} {
		if r := forelock(t, args...); r.code != 0 {
			t.Errorf("forelock %v: exit %d, want 0", args, r.code)
		}
	}
}

var listenRE = regexp.MustCompile(`on (http://\S+)`)

func TestServeAndRemoteAnchor(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	pub := filepath.Join(logDir, "log.pub")
	mustOK(t, "log", "init", "--dir", logDir)

	ctx, cancel := context.WithCancel(context.Background())
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"log", "serve", "--dir", logDir, "--addr", "127.0.0.1:0"}, &out, &errb)
	}()
	var url string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if m := listenRE.FindStringSubmatch(out.String()); m != nil {
			url = m[1]
			break
		}
	}
	if url == "" {
		cancel()
		t.Fatalf("server did not start: %s %s", out.String(), errb.String())
	}

	f := filepath.Join(dir, "remote.txt")
	write(t, f, "anchored via the server")
	mustOK(t, "anchor", f, "--server", url, "--pubkey", pub)
	mustOK(t, "verify", f, f+".qproof", "--pubkey", pub)
	mustFail(t, "anchor", f, "--server", "http://127.0.0.1:1", "--force")

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("serve exited %d: %s", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not shut down")
	}
	// The server held the log open; afterwards the log is intact and
	// contains the remotely anchored entry.
	r := mustOK(t, "log", "verify", "--dir", logDir)
	if !strings.Contains(r.stdout, "entries:     1") {
		t.Fatal(r.stdout)
	}
}

func TestServeRefusesOpenNetworkAddress(t *testing.T) {
	for addr, local := range map[string]bool{
		"127.0.0.1:8080": true, "[::1]:8080": true, "localhost:0": true,
		":8080": false, "0.0.0.0:8080": false, "192.0.2.1:80": false, "example.org:80": false,
	} {
		if loopbackAddr(addr) != local {
			t.Errorf("loopbackAddr(%q) = %v", addr, !local)
		}
	}
	var out, errb bytes.Buffer
	dir := filepath.Join(t.TempDir(), "none")
	run(context.Background(), []string{"log", "serve", "--dir", dir, "--addr", "0.0.0.0:0"}, &out, &errb)
	if !strings.Contains(errb.String(), "--token-file") {
		t.Errorf("serve on every address without a token: %s", errb.String())
	}
}
