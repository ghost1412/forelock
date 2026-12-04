package main

import (
	"encoding/json"
	"github.com/ghost1412/forelock/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const shippedSignals = "../../signals/signals.json"

// reviewedSeed writes a copy of the shipped signals with every signal marked
// as reviewed, all green except one watch, so these tests do not depend on the review state of the real
// file (that state is covered by the canary package tests).
func reviewedSeed(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(shippedSignals)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for i, sg := range doc["signals"].([]any) {
		m := sg.(map[string]any)
		m["status"] = "green"
		if i == 0 {
			m["status"] = "watch" // a single watch keeps the level GREEN
		}
		m["last_reviewed"] = "2026-12-03"
		delete(m, "needs_review")
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "signals.json")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCanaryCLI(t *testing.T) {
	dir := t.TempDir()
	seedSignals := reviewedSeed(t)

	r := mustOK(t, "canary", "status", "--file", seedSignals)
	if !strings.Contains(r.stdout, "Canary level: GREEN") {
		t.Fatalf("status:\n%s", r.stdout)
	}

	mustOK(t, "canary", "keygen", "--out-dir", dir)
	key, pub := filepath.Join(dir, "canary.key"), filepath.Join(dir, "canary.pub")
	if st, err := os.Stat(key); err != nil || testutil.PermsEnforced && st.Mode().Perm() != 0o600 {
		t.Fatalf("private key: %v %v", st, err)
	}
	mustFail(t, "canary", "keygen", "--out-dir", dir) // never overwrites a key

	feed := filepath.Join(dir, "feed.json")
	r = mustOK(t, "canary", "sign", "--key", key, "--file", seedSignals, "--out", feed, "--generated-at", "2026-12-04T10:00:00Z")
	if !strings.Contains(r.stdout, "level GREEN") {
		t.Fatal(r.stdout)
	}
	r = mustOK(t, "canary", "verify", feed, "--pubkey", pub)
	if !strings.Contains(r.stdout, "VALID") || !strings.Contains(r.stdout, "matches") {
		t.Fatalf("verify:\n%s", r.stdout)
	}
	if got := mustOK(t, "canary", "pubkey", "--key", key).stdout; got != read(t, pub) {
		t.Error("pubkey output differs from canary.pub")
	}
	// Without a pinned key it works but warns loudly.
	r = mustOK(t, "canary", "verify", feed)
	if !strings.Contains(r.err, "NOT independently verified") || !strings.Contains(r.stdout, "NOT PINNED") {
		t.Errorf("unpinned verify: %s | %s", r.stdout, r.err)
	}

	// Reproducible: same key is not required to be deterministic (hedged
	// signing), but the signed content is.
	feed2 := filepath.Join(dir, "feed2.json")
	mustOK(t, "canary", "sign", "--key", key, "--file", seedSignals, "--out", feed2, "--generated-at", "2026-12-04T10:00:00Z")
	mustOK(t, "canary", "verify", feed2, "--pubkey", pub)

	// Tampering.
	orig := read(t, feed)
	for name, edit := range map[string]func(string) string{
		"level":   func(s string) string { return strings.Replace(s, `"level": "GREEN"`, `"level": "ALERT"`, 1) },
		"status":  func(s string) string { return strings.Replace(s, `"status": "watch"`, `"status": "green"`, 1) },
		"summary": func(s string) string { return strings.Replace(s, "informational", "a guarantee", 1) },
		"source": func(s string) string {
			return strings.Replace(s, "https://eprint.iacr.org/", "https://evil.example/", 1)
		},
		"time": func(s string) string { return strings.Replace(s, "2026-12-04T10:00:00Z", "2027-01-01T00:00:00Z", 1) },
	} {
		tampered := filepath.Join(dir, "t.json")
		write(t, tampered, edit(orig))
		if edit(orig) == orig {
			t.Fatalf("%s: edit did not change the feed", name)
		}
		if r := forelock(t, "canary", "verify", tampered, "--pubkey", pub); r.code != 1 {
			t.Errorf("%s: exit %d, want 1", name, r.code)
		}
	}
	// Wrong key.
	other := t.TempDir()
	mustOK(t, "canary", "keygen", "--out-dir", other)
	r = mustFail(t, "canary", "verify", feed, "--pubkey", filepath.Join(other, "canary.pub"))
	if !strings.Contains(r.err, "different key") {
		t.Errorf("wrong key: %s", r.err)
	}

	// Bad signals file is rejected before anything is signed.
	bad := filepath.Join(dir, "bad.json")
	write(t, bad, `{"schema_version":1,"notice":"","signals":[]}`)
	mustFail(t, "canary", "sign", "--key", key, "--file", bad, "--out", filepath.Join(dir, "never.json"))
	if _, err := os.Stat(filepath.Join(dir, "never.json")); err == nil {
		t.Error("feed written from invalid signals")
	}
	if r := forelock(t, "canary", "sign"); r.code != 2 {
		t.Errorf("missing --key: exit %d", r.code)
	}
}
