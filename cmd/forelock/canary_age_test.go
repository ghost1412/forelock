package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCanaryVerifyMaxAge(t *testing.T) {
	dir := t.TempDir()
	mustOK(t, "canary", "keygen", "--out-dir", dir)
	feed := filepath.Join(dir, "feed.json")
	pub := filepath.Join(dir, "canary.pub")
	signals := filepath.Join("..", "..", "signals", "signals.json")
	mustOK(t, "canary", "sign", "--key", filepath.Join(dir, "canary.key"), "--file", signals, "--out", feed,
		"--generated-at", "2026-12-04T10:00:00Z")
	r := mustOK(t, "canary", "verify", feed, "--pubkey", pub, "--max-age", "1000000h")
	if !strings.Contains(r.stdout, "ago") {
		t.Errorf("the feed's age is not shown:\n%s", r.stdout)
	}
	// A feed that was generated on a fixed past date is older than an hour.
	r = mustFail(t, "canary", "verify", feed, "--pubkey", pub, "--max-age", "1h")
	if !strings.Contains(r.err, "max-age") {
		t.Errorf("an old feed was not refused: %s", r.err)
	}
}
