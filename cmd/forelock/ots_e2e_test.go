package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghost1412/forelock/pkg/ots"
)

// otsFake is a calendar for the CLI tests. It remembers the commitment it was
// sent, answers POST /digest with
//
//	append <salt>, sha256 -> pending(own URL)
//
// and, once done, GET /timestamp/<msg at the pending node> with
//
//	prepend <pre>, sha256 -> bitcoin(height)
type otsFake struct {
	srv    *httptest.Server
	salt   []byte
	pre    []byte
	height uint64

	mu     sync.Mutex
	commit []byte
	done   bool
}

func newOTSFake(t *testing.T) *otsFake {
	c := &otsFake{salt: []byte{0xca, 0xfe}, pre: []byte{0xbe, 0xef}, height: 840000}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/digest":
			c.commit, _ = io.ReadAll(io.LimitReader(r.Body, 64))
			p, _ := ots.NewPending(c.srv.URL)
			ts := &ots.Timestamp{}
			ts.Then(ots.OpAppend, c.salt).Then(ots.OpSHA256, nil).AddAttestation(p)
			out, _ := ots.MarshalTimestamp(ts)
			w.Write(out)
		case strings.HasPrefix(r.URL.Path, "/timestamp/"):
			if !c.done {
				http.Error(w, "Pending confirmation in Bitcoin blockchain", http.StatusNotFound)
				return
			}
			bc, _ := ots.NewBitcoin(c.height)
			ts := &ots.Timestamp{}
			ts.Then(ots.OpPrepend, c.pre).Then(ots.OpSHA256, nil).AddAttestation(bc)
			out, _ := ots.MarshalTimestamp(ts)
			w.Write(out)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *otsFake) sent() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.commit...)
}

func (c *otsFake) complete() { c.mu.Lock(); c.done = true; c.mu.Unlock() }

// root is the merkle root the completed tree commits to, computed with
// crypto/sha256 directly (not with the ots package).
func (c *otsFake) root() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := sha256.Sum256(append(append([]byte(nil), c.commit...), c.salt...))
	b := sha256.Sum256(append(append([]byte(nil), c.pre...), a[:]...))
	return b[:]
}

func reverse(b []byte) []byte {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return r
}

// header80 builds a block header carrying root (header byte order) and a time.
func header80(root []byte, unix uint32) []byte {
	h := make([]byte, 80)
	h[0] = 1
	copy(h[36:68], root)
	h[68], h[69], h[70], h[71] = byte(unix), byte(unix>>8), byte(unix>>16), byte(unix>>24)
	return h
}

func TestOTSEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	pub := filepath.Join(logDir, "log.pub")
	file := filepath.Join(dir, "contract.txt")
	write(t, file, "I agree.\n")
	mustOK(t, "log", "init", "--dir", logDir)
	mustOK(t, "anchor", file, "--dir", logDir, "--pubkey", pub)
	qproof := file + ".qproof"
	otsDir := filepath.Join(dir, "ots")
	cal := newOTSFake(t)

	// 1. stamp
	r := mustOK(t, "ots", "stamp", "--dir", logDir, "--out-dir", otsDir, "--calendar", cal.srv.URL)
	if !strings.Contains(r.stdout, "PENDING") || !strings.Contains(r.stdout, "accepted") {
		t.Fatalf("stamp output: %s", r.stdout)
	}
	files, _ := filepath.Glob(filepath.Join(otsDir, "*.ots"))
	if len(files) != 1 || len(filepath.Base(files[0])) != 64+len(".ots") {
		t.Fatalf("sidecar files: %v", files)
	}
	otsFile := files[0]
	// The calendar must have been sent a blinded commitment, never the digest.
	if sent := cal.sent(); len(sent) != 32 || hex.EncodeToString(sent) == digestOf(t, otsFile) {
		t.Fatalf("calendar was sent %x: not a blinded commitment", sent)
	}

	// Stamping again is idempotent.
	if r := mustOK(t, "ots", "stamp", "--dir", logDir, "--out-dir", otsDir, "--calendar", cal.srv.URL); !strings.Contains(r.stdout, "already stamped") {
		t.Fatalf("second stamp: %s", r.stdout)
	}

	// 2. verify while pending: exit 0, clearly pending, no time claimed.
	r = mustOK(t, "ots", "verify", otsFile, "--checkpoint", qproof, "--pubkey", pub)
	if !strings.Contains(r.stdout, "PENDING at calendar "+cal.srv.URL) || !strings.Contains(r.stdout, "STATUS: PENDING") ||
		strings.Contains(r.stdout, "existed no later than") {
		t.Fatalf("pending verify: %s", r.stdout)
	}

	// 3. upgrade before completion: file unchanged.
	before, _ := os.ReadFile(otsFile)
	r = mustOK(t, "ots", "upgrade", otsDir, "--calendar", cal.srv.URL)
	if after, _ := os.ReadFile(otsFile); string(before) != string(after) || !strings.Contains(r.stdout, "unchanged") {
		t.Fatalf("upgrade before completion changed the file: %s", r.stdout)
	}
	// Without --calendar the loopback calendar is not on the allow list.
	r = mustOK(t, "ots", "upgrade", otsFile)
	if !strings.Contains(r.stdout, "skipped") {
		t.Fatalf("expected a skip: %s", r.stdout)
	}

	// 4. complete and upgrade.
	cal.complete()
	r = mustOK(t, "ots", "upgrade", otsFile, "--calendar", cal.srv.URL)
	if !strings.Contains(r.stdout, "upgraded") || !strings.Contains(r.stdout, "updated") {
		t.Fatalf("upgrade: %s", r.stdout)
	}
	if entries, _ := os.ReadDir(otsDir); len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}

	// 5. verify with no Bitcoin data: expected root shown, nothing trusted.
	root := cal.root()
	r = mustOK(t, "ots", "verify", otsFile, "--checkpoint", qproof, "--pubkey", pub)
	if !strings.Contains(r.stdout, "Bitcoin block 840000") ||
		!strings.Contains(r.stdout, "merkle root "+hex.EncodeToString(reverse(root))) ||
		!strings.Contains(r.stdout, "not independently checked against Bitcoin") ||
		!strings.Contains(r.stdout, "STATUS: UNCHECKED") ||
		strings.Contains(r.stdout, "existed no later than") || strings.Contains(r.stdout, "CONFIRMED") {
		t.Fatalf("unconfirmed verify: %s", r.stdout)
	}

	// 6. verify with a header the user supplies.
	hdrPath := filepath.Join(dir, "block.hdr")
	blockTime := time.Date(2024, 4, 20, 0, 9, 27, 0, time.UTC)
	if err := os.WriteFile(hdrPath, header80(root, uint32(blockTime.Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	r = mustOK(t, "ots", "verify", otsFile, "--checkpoint", qproof, "--pubkey", pub, "--block-header-file", hdrPath)
	if !strings.Contains(r.stdout, "CONFIRMED") || !strings.Contains(r.stdout, "checkpoint existed no later than 2024-04-20T00:09:27Z") {
		t.Fatalf("confirmed verify: %s", r.stdout)
	}
	// Hex header text works too.
	hexPath := filepath.Join(dir, "block.hex")
	write(t, hexPath, hex.EncodeToString(header80(root, uint32(blockTime.Unix())))+"\n")
	mustOK(t, "ots", "verify", otsFile, "--digest", digestOf(t, otsFile), "--block-header-file", hexPath)

	// 7. merkle root flag, display order; with and without a height.
	r = mustOK(t, "ots", "verify", otsFile, "--checkpoint", qproof, "--bitcoin-merkle-root", hex.EncodeToString(reverse(root)))
	if !strings.Contains(r.stdout, "existed no later than Bitcoin block 840000 (as claimed by the proof)") {
		t.Fatalf("root-only: %s", r.stdout)
	}
	mustOK(t, "ots", "verify", otsFile, "--checkpoint", qproof, "--bitcoin-merkle-root", "840000:"+hex.EncodeToString(reverse(root)))
	// Wrong height, wrong root, wrong byte order: all FAILED.
	for name, v := range map[string]string{
		"wrong height": "840001:" + hex.EncodeToString(reverse(root)),
		"wrong root":   strings.Repeat("ab", 32),
		"byte order":   hex.EncodeToString(root),
	} {
		r := mustFail(t, "ots", "verify", otsFile, "--checkpoint", qproof, "--bitcoin-merkle-root", v)
		if !strings.Contains(r.err, "FAILED") || strings.Contains(r.stdout, "existed no later than") {
			t.Errorf("%s: stdout=%s stderr=%s", name, r.stdout, r.err)
		}
	}
	if r := forelock(t, "ots", "verify", otsFile, "--bitcoin-merkle-root", "zz"); r.code != 2 {
		t.Errorf("malformed root flag: exit %d", r.code)
	}

	// 8. an explorer, opt in, with a loud notice.
	esplora := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hash := strings.Repeat("00", 31) + "01"
		switch req.URL.Path {
		case "/api/block-height/840000":
			fmt.Fprint(w, hash)
		case "/api/block/" + hash:
			fmt.Fprintf(w, `{"id":%q,"height":840000,"timestamp":%d,"merkle_root":%q}`, hash, blockTime.Unix(), hex.EncodeToString(reverse(root)))
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(esplora.Close)
	r = mustOK(t, "ots", "verify", otsFile, "--checkpoint", qproof, "--explorer", esplora.URL+"/api")
	if !strings.Contains(r.err, "NOTICE") || !strings.Contains(r.err, "third-party") ||
		!strings.Contains(r.stdout, "checkpoint existed no later than 2024-04-20T00:09:27Z") {
		t.Fatalf("explorer: stdout=%s stderr=%s", r.stdout, r.err)
	}

	// 9. forelock verify --ots.
	r = mustOK(t, "verify", file, qproof, "--pubkey", pub, "--ots", otsFile)
	if !strings.HasPrefix(r.stdout, "VALID") || !strings.Contains(r.stdout, "not independently checked against Bitcoin") ||
		strings.Contains(r.stdout, "existed no later than 2") {
		t.Fatalf("verify --ots: %s", r.stdout)
	}
	r = mustOK(t, "verify", file, qproof, "--pubkey", pub, "--ots", otsFile, "--block-header-file", hdrPath)
	if !strings.Contains(r.stdout, "checkpoint existed no later than 2024-04-20T00:09:27Z") {
		t.Fatalf("verify --ots with header: %s", r.stdout)
	}
	if r := forelock(t, "verify", file, qproof, "--pubkey", pub, "--block-header-file", hdrPath); r.code != 2 {
		t.Errorf("evidence flag without --ots: exit %d", r.code)
	}

	// 10. a tampered hash path is caught, an .ots for another checkpoint is refused.
	raw, _ := os.ReadFile(otsFile)
	tampered := filepath.Join(dir, "tampered.ots")
	bad := append([]byte(nil), raw...)
	// Last match: the file's digest comes first and may contain the same bytes.
	i := strings.LastIndex(string(bad), string(cal.pre)) // the prepend argument in the path
	if i < 0 {
		t.Fatal("could not find the path bytes to tamper with")
	}
	bad[i] ^= 0x01
	if err := os.WriteFile(tampered, bad, 0o644); err != nil {
		t.Fatal(err)
	}
	r = mustFail(t, "verify", file, qproof, "--pubkey", pub, "--ots", tampered, "--block-header-file", hdrPath)
	if !strings.Contains(r.err, "FAILED") || strings.Contains(r.stdout, "existed no later than 2") {
		t.Fatalf("tampered path: stdout=%s stderr=%s", r.stdout, r.err)
	}
	// Without evidence a tampered path simply shows a different root.
	r = mustOK(t, "ots", "verify", tampered, "--checkpoint", qproof)
	if strings.Contains(r.stdout, hex.EncodeToString(reverse(root))) {
		t.Fatal("tampered file still reports the genuine merkle root")
	}

	file2 := filepath.Join(dir, "second.txt")
	write(t, file2, "second\n")
	mustOK(t, "anchor", file2, "--dir", logDir, "--pubkey", pub)
	r = mustFail(t, "verify", file2, file2+".qproof", "--pubkey", pub, "--ots", otsFile)
	if !strings.Contains(r.err, "different digest") {
		t.Fatalf("mismatched checkpoint: %s", r.err)
	}

	// 11. malformed and missing files.
	junk := filepath.Join(dir, "junk.ots")
	write(t, junk, "not an ots file")
	r = mustFail(t, "ots", "verify", junk)
	if !strings.Contains(r.err, "not a valid OpenTimestamps file") {
		t.Fatalf("junk: %s", r.err)
	}
	mustFail(t, "ots", "upgrade", junk)
	mustFail(t, "ots", "verify", filepath.Join(dir, "missing.ots"))
	mustFail(t, "ots", "verify", otsFile, "--digest", strings.Repeat("00", 32))
	if r := forelock(t, "ots", "verify", otsFile, "--digest", "abc"); r.code != 2 {
		t.Errorf("bad --digest: exit %d", r.code)
	}
}

func digestOf(t *testing.T, otsFile string) string {
	t.Helper()
	raw, _ := os.ReadFile(otsFile)
	f, err := ots.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(f.Digest)
}

func TestOTSStampInputsAndFailures(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "log")
	pub := filepath.Join(logDir, "log.pub")
	file := filepath.Join(dir, "f.txt")
	write(t, file, "x\n")
	mustOK(t, "log", "init", "--dir", logDir)
	mustOK(t, "anchor", file, "--dir", logDir, "--pubkey", pub)
	cal := newOTSFake(t)

	// Checkpoint from a .qproof, and with the signature checked.
	out := filepath.Join(dir, "o1")
	r := mustOK(t, "ots", "stamp", file+".qproof", "--pubkey", pub, "--out-dir", out, "--calendar", cal.srv.URL)
	if strings.Contains(r.err, "signature was not checked") {
		t.Errorf("pubkey given but warned: %s", r.err)
	}
	// Same checkpoint from the log directory gives the same sidecar name.
	out2 := filepath.Join(dir, "o2")
	mustOK(t, "ots", "stamp", "--dir", logDir, "--out-dir", out2, "--calendar", cal.srv.URL)
	a, _ := filepath.Glob(filepath.Join(out, "*.ots"))
	b, _ := filepath.Glob(filepath.Join(out2, "*.ots"))
	if len(a) != 1 || len(b) != 1 || filepath.Base(a[0]) != filepath.Base(b[0]) {
		t.Fatalf("%v vs %v", a, b)
	}
	// A plain checkpoint JSON file works and warns about the unchecked signature.
	cpJSON := filepath.Join(dir, "cp.json")
	{
		var m map[string]any
		raw, _ := os.ReadFile(file + ".qproof")
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		cpRaw, _ := json.Marshal(m["checkpoint"])
		write(t, cpJSON, string(cpRaw))
	}
	r = mustOK(t, "ots", "stamp", cpJSON, "--out-dir", filepath.Join(dir, "o3"), "--calendar", cal.srv.URL)
	if !strings.Contains(r.err, "signature was not checked") {
		t.Errorf("expected the unchecked-signature note: %s", r.err)
	}

	// A checkpoint signed by another key is refused with --pubkey.
	otherLog := filepath.Join(dir, "other")
	mustOK(t, "log", "init", "--dir", otherLog)
	mustFail(t, "ots", "stamp", file+".qproof", "--pubkey", filepath.Join(otherLog, "log.pub"), "--out-dir", filepath.Join(dir, "o4"), "--calendar", cal.srv.URL)

	// An unreachable calendar: failure, nothing written.
	out5 := filepath.Join(dir, "o5")
	r = mustFail(t, "ots", "stamp", "--dir", logDir, "--out-dir", out5, "--calendar", "http://127.0.0.1:1", "--timeout", "1s")
	if !strings.Contains(r.err, "FAILED") {
		t.Errorf("stderr: %s", r.err)
	}
	if entries, _ := os.ReadDir(out5); len(entries) != 0 {
		t.Errorf("files written on failure: %v", entries)
	}
	// --min-calendars above the number configured is rejected.
	mustFail(t, "ots", "stamp", "--dir", logDir, "--out-dir", out5, "--calendar", cal.srv.URL, "--min-calendars", "2")
	// Not a checkpoint.
	junk := filepath.Join(dir, "junk")
	write(t, junk, "hello")
	mustFail(t, "ots", "stamp", junk, "--out-dir", out5)
	if r := forelock(t, "ots"); r.code != 2 {
		t.Errorf("exit %d", r.code)
	}
	if r := forelock(t, "ots", "bogus"); r.code != 2 {
		t.Errorf("exit %d", r.code)
	}
}
