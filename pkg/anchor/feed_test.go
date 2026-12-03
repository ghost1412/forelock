package anchor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

type feedFixture struct {
	sk     *pqsig.PrivateKey
	origin string
	feed   *GitFeed
	t0     time.Time
}

func newFeedFixture(t *testing.T) *feedFixture {
	t.Helper()
	sk, err := pqsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return &feedFixture{sk: sk, origin: "forelock-log/abc123", t0: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC),
		feed: &GitFeed{Dir: filepath.Join(t.TempDir(), FeedDir), LogKey: sk.Public()}}
}

func (f *feedFixture) cp(t *testing.T, size uint64, seed string, at time.Duration) log.SignedCheckpoint {
	t.Helper()
	cp, err := log.SignCheckpoint(f.sk, log.Checkpoint{Origin: f.origin, TreeSize: size, RootHash: merkle.LeafHash([]byte(seed)), Timestamp: f.t0.Add(at)})
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

func lines(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(data), "\n")
}

func TestFeedFileName(t *testing.T) {
	for in, want := range map[string]string{
		"forelock-log/abc": "forelock-log%2Fabc.jsonl",
		"host:8080/x":      "host%3A8080%2Fx.jsonl",
		"plain":            "plain.jsonl",
		"a%2Fb":            "a%252Fb.jsonl", // no collision with "a/b"
	} {
		if got := FeedFileName(in); got != want {
			t.Errorf("FeedFileName(%q) = %q, want %q", in, got, want)
		}
		if strings.ContainsAny(FeedFileName(in), `/:\`) {
			t.Errorf("unsafe file name for %q", in)
		}
	}
}

func TestGitFeedAppendOnlyRules(t *testing.T) {
	f := newFeedFixture(t)
	ctx := context.Background()
	path := f.feed.Path(f.origin)

	if _, err := f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: f.cp(t, 5, "a", 0)}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: f.cp(t, 9, "b", time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if lines(t, path) != 2 {
		t.Fatalf("%d lines", lines(t, path))
	}
	// Re-publishing the same head is idempotent.
	if loc, err := f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: f.cp(t, 9, "b", time.Hour)}); err != nil || !strings.Contains(loc, "already recorded") {
		t.Fatalf("idempotent publish: %q %v", loc, err)
	}
	if lines(t, path) != 2 {
		t.Fatal("idempotent publish appended a line")
	}
	// Same size, different root: equivocation.
	if _, err := f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: f.cp(t, 9, "other", 2*time.Hour)}); !errors.Is(err, ErrFeedConflict) {
		t.Errorf("equivocation: %v", err)
	}
	// Older size.
	if _, err := f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: f.cp(t, 7, "c", 2*time.Hour)}); !errors.Is(err, ErrFeedRegression) {
		t.Errorf("older size: %v", err)
	}
	// Larger size but earlier timestamp.
	if _, err := f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: f.cp(t, 12, "d", -time.Hour)}); !errors.Is(err, ErrFeedRegression) {
		t.Errorf("backdated: %v", err)
	}
	// A checkpoint the log key did not sign is refused.
	forged := f.cp(t, 20, "e", 3*time.Hour)
	forged.Signature[0] ^= 1
	if _, err := f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: forged}); err == nil {
		t.Error("forged checkpoint accepted")
	}
	other, _ := pqsig.GenerateKey()
	foreign, _ := log.SignCheckpoint(other, f.cp(t, 20, "e", 3*time.Hour).Checkpoint)
	if _, err := f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: foreign}); err == nil {
		t.Error("checkpoint of another key accepted")
	}
	if lines(t, path) != 2 {
		t.Fatalf("refused records changed the file: %d lines", lines(t, path))
	}
	if _, err := (&GitFeed{Dir: f.feed.Dir}).Publish(ctx, witness.CosignedCheckpoint{Checkpoint: f.cp(t, 30, "z", 4*time.Hour)}); err == nil {
		t.Error("feed without a log key accepted a record")
	}
}

func TestGitFeedAddsNewWitnessesToSameHead(t *testing.T) {
	f := newFeedFixture(t)
	ctx := context.Background()
	cp := f.cp(t, 4, "x", 0)
	w1, _ := pqsig.GenerateKey()
	w2, _ := pqsig.GenerateKey()
	c1, _ := witness.Sign(w1, cp.Checkpoint, f.t0)
	c2, _ := witness.Sign(w2, cp.Checkpoint, f.t0)

	f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: cp, Cosignatures: []witness.Cosignature{c1}})
	f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: cp, Cosignatures: []witness.Cosignature{c1, c2}})
	f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: cp, Cosignatures: []witness.Cosignature{c1, c2}})
	recs, err := ReadFeed(f.feed.Path(f.origin), f.sk.Public())
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || len(recs[1].Cosignatures) != 1 || recs[1].Cosignatures[0].Witness != c2.Witness {
		t.Fatalf("records: %+v", recs)
	}
}

func TestReadFeedDetectsTampering(t *testing.T) {
	f := newFeedFixture(t)
	ctx := context.Background()
	for i, sz := range []uint64{1, 2, 3} {
		if _, err := f.feed.Publish(ctx, witness.CosignedCheckpoint{Checkpoint: f.cp(t, sz, "s"+string(rune('a'+i)), time.Duration(i)*time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	path := f.feed.Path(f.origin)
	good, _ := os.ReadFile(path)
	if _, err := ReadFeed(path, f.sk.Public()); err != nil {
		t.Fatal(err)
	}
	ls := strings.SplitAfter(string(good), "\n")
	cases := map[string]string{
		"edited tree size":              strings.Replace(string(good), `"tree_size":2`, `"tree_size":22`, 1),
		"truncated line":                string(good[:len(good)-5]),
		"swapped lines":                 ls[1] + ls[0] + ls[2],
		"blank line":                    ls[0] + "\n" + ls[1] + ls[2],
		"garbage":                       string(good) + "garbage\n",
		"unknown field":                 strings.Replace(string(good), `"format"`, `"x":1,"format"`, 1),
		"duplicate then different root": ls[0] + ls[1] + strings.Replace(ls[1], `"root_hash":"`, `"root_hash":"0`, 1),
	}
	for name, content := range cases {
		os.WriteFile(path, []byte(content), 0o644)
		if _, err := ReadFeed(path, f.sk.Public()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Wrong trusted key.
	os.WriteFile(path, good, 0o644)
	other, _ := pqsig.GenerateKey()
	if _, err := ReadFeed(path, other.Public()); err == nil {
		t.Error("feed accepted under the wrong key")
	}
	// Missing file is distinguishable.
	if _, err := ReadFeed(filepath.Join(t.TempDir(), "nope"), nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}
