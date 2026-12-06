package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startCmd runs a long-lived command (a server) in the background and returns
// the URL it announced and a function that stops it and checks it exited
// cleanly.
func startCmd(t *testing.T, args ...string) (string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var out, errb syncBuffer
	done := make(chan int, 1)
	go func() { done <- run(ctx, args, &out, &errb) }()
	var url string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if m := listenRE.FindStringSubmatch(out.String()); m != nil {
			url = m[1]
			break
		}
	}
	if url == "" {
		cancel()
		t.Fatalf("%v did not start: %s %s", args, out.String(), errb.String())
	}
	var once bool
	stop := func() {
		if once {
			return
		}
		once = true
		cancel()
		select {
		case code := <-done:
			if code != 0 {
				t.Errorf("%v exited %d: %s", args, code, errb.String())
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%v did not shut down", args)
		}
	}
	t.Cleanup(stop)
	return url, stop
}

func TestWitnessCLIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	logPub := filepath.Join(logDir, "log.pub")
	mustOK(t, "log", "init", "--dir", logDir)

	var wDirs, wPubs, wURLs []string
	var stops []func()
	for i := 0; i < 3; i++ {
		d := filepath.Join(dir, "w"+string(rune('1'+i)))
		r := mustOK(t, "witness", "init", "--dir", d, "--log-pubkey", logPub)
		if !strings.Contains(r.stdout, "key fingerprint:") {
			t.Fatal(r.stdout)
		}
		wDirs = append(wDirs, d)
		wPubs = append(wPubs, filepath.Join(d, "witness.pub"))
		url, stop := startCmd(t, "witness", "serve", "--dir", d, "--addr", "127.0.0.1:0")
		wURLs = append(wURLs, url)
		stops = append(stops, stop)
	}
	// Re-initialising is refused.
	mustFail(t, "witness", "init", "--dir", wDirs[0], "--log-pubkey", logPub)

	logURL, stopLog := startCmd(t, "log", "serve", "--dir", logDir, "--addr", "127.0.0.1:0",
		"--witness", wURLs[0], "--witness", wURLs[1], "--witness", wURLs[2], "--witness-interval", "20ms")

	f := filepath.Join(dir, "contract.txt")
	write(t, f, "witnessed contract\n")
	r := mustOK(t, "anchor", f, "--server", logURL, "--pubkey", logPub, "--wait-witnesses", "--min-witnesses", "3", "--witness-timeout", "10s")
	if !strings.Contains(r.stdout, "witnesses: cosignatures from at least 3") {
		t.Errorf("anchor output: %s", r.stdout)
	}
	proofPath := f + ".qproof"
	if !strings.Contains(read(t, proofPath), `"version": 2`) {
		t.Fatal("witnessed proof is not version 2")
	}

	keyArgs := func(n int) []string {
		var a []string
		for _, p := range wPubs[:n] {
			a = append(a, "--witness-key", p)
		}
		return a
	}
	verify := func(extra ...string) result {
		return forelock(t, append([]string{"verify", f, proofPath, "--pubkey", logPub}, extra...)...)
	}

	// Quorum satisfied: K=1, K=n.
	for _, q := range []string{"1", "2", "3"} {
		r := verify(append(keyArgs(3), "--quorum", q)...)
		if r.code != 0 || !strings.Contains(r.stdout, "WITNESSED: 3 trusted witness(es) cosigned (quorum "+q+" met)") {
			t.Fatalf("quorum %s: exit %d\n%s\n%s", q, r.code, r.stdout, r.err)
		}
		if !strings.Contains(r.stdout, "witnessed no later than:") {
			t.Errorf("missing witnessed-by time:\n%s", r.stdout)
		}
	}
	// K > n fails.
	if r := verify(append(keyArgs(3), "--quorum", "4")...); r.code != 1 || !strings.Contains(r.err, "FAILED") {
		t.Errorf("K>n: exit %d %s", r.code, r.err)
	}
	// Only one trusted key but quorum 2 fails.
	if r := verify(append(keyArgs(1), "--quorum", "2")...); r.code != 1 {
		t.Errorf("1 key, quorum 2: exit %d", r.code)
	}
	// Keys without a quorum (and a quorum without keys) are a usage error.
	if r := verify(keyArgs(1)...); r.code != 2 {
		t.Errorf("keys without quorum: exit %d", r.code)
	}
	if r := verify("--quorum", "1"); r.code != 2 {
		t.Errorf("quorum without keys: exit %d", r.code)
	}
	// No quorum: valid, with a clear NOT WITNESSED notice.
	r = verify()
	if r.code != 0 || !strings.Contains(r.stdout, "NOT WITNESSED: witnesses not required") {
		t.Fatalf("no quorum: exit %d\n%s", r.code, r.stdout)
	}
	// A witness the verifier does not trust never counts.
	other := filepath.Join(dir, "other")
	mustOK(t, "witness", "init", "--dir", other, "--log-pubkey", logPub)
	if r := verify("--witness-key", filepath.Join(other, "witness.pub"), "--quorum", "1"); r.code != 1 || !strings.Contains(r.err, "NOT WITNESSED") {
		t.Errorf("untrusted witness: exit %d %s", r.code, r.err)
	}

	// Tamper cases on the proof file.
	edits := map[string]func(m map[string]any){
		"cosignature signature": func(m map[string]any) {
			c := m["cosignatures"].([]any)[0].(map[string]any)
			c["signature"] = flipFirst(c["signature"].(string))
		},
		"cosignature time": func(m map[string]any) {
			c := m["cosignatures"].([]any)[1].(map[string]any)
			c["timestamp"] = "2001-01-01T00:00:00Z"
		},
		"drop cosignatures": func(m map[string]any) { m["cosignatures"] = []any{} },
		"checkpoint root":   func(m map[string]any) { c := sub(m, "checkpoint"); c["root_hash"] = flipFirst(c["root_hash"].(string)) },
		"downgrade to v1":   func(m map[string]any) { m["version"] = float64(1) },
	}
	for name, edit := range edits {
		tampered := filepath.Join(dir, "t.qproof")
		copyFile(t, proofPath, tampered)
		editProof(t, tampered, edit)
		r := forelock(t, append([]string{"verify", f, tampered, "--pubkey", logPub, "--quorum", "3"}, keyArgs(3)...)...)
		if r.code != 1 {
			t.Errorf("%s: exit %d, want 1\n%s", name, r.code, r.stdout)
		}
	}

	// A log fed to the witnesses stays witnessed after more appends.
	f2 := filepath.Join(dir, "second.txt")
	write(t, f2, "second\n")
	mustOK(t, "anchor", f2, "--server", logURL, "--pubkey", logPub, "--wait-witnesses", "--min-witnesses", "2")
	mustOK(t, append([]string{"verify", f2, f2 + ".qproof", "--pubkey", logPub, "--quorum", "2"}, keyArgs(3)...)...)

	// Feed: append the checkpoint, verify the file, tamper with it.
	feedDir := filepath.Join(dir, "feed")
	waitUntil(t, func() bool {
		r := forelock(t, "feed", "append", "--server", logURL, "--pubkey", logPub, "--feed-dir", feedDir)
		return r.code == 0
	})
	r = mustOK(t, "feed", "append", "--server", logURL, "--pubkey", logPub, "--feed-dir", feedDir)
	if !strings.Contains(r.stdout, "Recorded checkpoint") {
		t.Error(r.stdout)
	}
	entries, _ := os.ReadDir(feedDir)
	if len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), ".jsonl") || strings.Contains(entries[0].Name(), "/") {
		t.Fatalf("feed dir: %v", entries)
	}
	feedFile := filepath.Join(feedDir, entries[0].Name())
	mustOK(t, "feed", "verify", feedFile, "--pubkey", logPub)
	data := read(t, feedFile)
	write(t, feedFile, strings.Replace(data, `"tree_size":`, `"tree_size":9`, 1))
	mustFail(t, "feed", "verify", feedFile, "--pubkey", logPub)
	// Wrong log key.
	mustFail(t, "feed", "append", "--server", logURL, "--pubkey", wPubs[0], "--feed-dir", feedDir)

	// Witness status reflects the cosigned checkpoint.
	stopLog()
	for _, s := range stops {
		s()
	}
	r = mustOK(t, "witness", "status", "--dir", wDirs[0])
	if !strings.Contains(r.stdout, "last cosigned:   tree size") {
		t.Errorf("status: %s", r.stdout)
	}
	// The witness state survives a restart.
	startCmd(t, "witness", "serve", "--dir", wDirs[0], "--addr", "127.0.0.1:0")
}

// If witnesses are unreachable, anchoring with --wait-witnesses still writes
// the (valid, unwitnessed) proof, then fails so scripts notice.
func TestAnchorWaitWitnessesFailureStillWritesProof(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	logPub := filepath.Join(logDir, "log.pub")
	mustOK(t, "log", "init", "--dir", logDir)
	logURL, _ := startCmd(t, "log", "serve", "--dir", logDir, "--addr", "127.0.0.1:0",
		"--witness", "http://127.0.0.1:1", "--witness-interval", "20ms")
	f := filepath.Join(dir, "a.txt")
	write(t, f, "a\n")
	r := mustFail(t, "anchor", f, "--server", logURL, "--pubkey", logPub, "--wait-witnesses", "--witness-timeout", "300ms")
	if !strings.Contains(r.err, "WITHOUT the requested witness cosignatures") {
		t.Errorf("stderr: %s", r.err)
	}
	mustOK(t, "verify", f, f+".qproof", "--pubkey", logPub)
	// Without --server, waiting for witnesses is a usage error.
	if r := forelock(t, "anchor", f, "--dir", logDir, "--wait-witnesses", "--force"); r.code != 2 {
		t.Errorf("exit %d, want 2", r.code)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	write(t, to, read(t, from))
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal("condition not reached in time")
}

func TestWitnessTokensEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logDir, logPub := filepath.Join(dir, "log"), filepath.Join(dir, "log", "log.pub")
	mustOK(t, "log", "init", "--dir", logDir)
	wDir := filepath.Join(dir, "w")
	mustOK(t, "witness", "init", "--dir", wDir, "--log-pubkey", logPub)
	tokens := filepath.Join(dir, "tokens.txt")
	write(t, tokens, "witness-secret\n")
	wURL, _ := startCmd(t, "witness", "serve", "--dir", wDir, "--addr", "127.0.0.1:0", "--token-file", tokens)

	f := filepath.Join(dir, "doc.txt")
	write(t, f, "needs a token\n")
	anchor := func(logURL string) result {
		return forelock(t, "anchor", f, "--server", logURL, "--pubkey", logPub, "--wait-witnesses",
			"--witness-timeout", "2s", "--force")
	}

	// A log that sends no token gets no cosignature.
	noTok, _ := startCmd(t, "log", "serve", "--dir", logDir, "--addr", "127.0.0.1:0", "--witness", wURL, "--witness-interval", "20ms")
	if r := anchor(noTok); r.code == 0 {
		t.Fatalf("cosigned without a token:\n%s", r.stdout)
	}
}

func TestWitnessTokenFromLog(t *testing.T) {
	dir := t.TempDir()
	logDir, logPub := filepath.Join(dir, "log"), filepath.Join(dir, "log", "log.pub")
	mustOK(t, "log", "init", "--dir", logDir)
	wDir := filepath.Join(dir, "w")
	mustOK(t, "witness", "init", "--dir", wDir, "--log-pubkey", logPub)
	tokens := filepath.Join(dir, "tokens.txt")
	write(t, tokens, "witness-secret\n")
	wURL, _ := startCmd(t, "witness", "serve", "--dir", wDir, "--addr", "127.0.0.1:0", "--token-file", tokens)
	sent := filepath.Join(dir, "sent.txt")
	write(t, sent, wURL+" witness-secret\n")
	logURL, _ := startCmd(t, "log", "serve", "--dir", logDir, "--addr", "127.0.0.1:0",
		"--witness", wURL, "--witness-token-file", sent, "--witness-interval", "20ms")

	f := filepath.Join(dir, "doc.txt")
	write(t, f, "needs a token\n")
	r := mustOK(t, "anchor", f, "--server", logURL, "--pubkey", logPub, "--wait-witnesses", "--witness-timeout", "10s")
	if !strings.Contains(r.stdout, "witnesses: cosignatures from at least 1") {
		t.Errorf("anchor output: %s", r.stdout)
	}
	mustOK(t, "verify", f, f+".qproof", "--pubkey", logPub, "--witness-key", filepath.Join(wDir, "witness.pub"), "--quorum", "1")

	// A second witness process on the same folder is refused, and status still works.
	var o2, e2 bytes.Buffer
	if code := run(context.Background(), []string{"witness", "serve", "--dir", wDir, "--addr", "127.0.0.1:0"}, &o2, &e2); code == 0 ||
		!strings.Contains(e2.String(), "another forelock process") {
		t.Errorf("second witness serve: exit %d, %s", code, e2.String())
	}
	mustOK(t, "witness", "status", "--dir", wDir)

	// A witness on an address other machines can reach needs a token file.
	var out, errb bytes.Buffer
	run(context.Background(), []string{"witness", "serve", "--dir", wDir, "--addr", "0.0.0.0:0"}, &out, &errb)
	if !strings.Contains(errb.String(), "--open-cosign") {
		t.Errorf("witness on every address without a token: %s", errb.String())
	}
}
