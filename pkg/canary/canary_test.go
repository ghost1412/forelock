package canary

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ghost1412/forelock/pkg/pqsig"
)

func sig(id string, st Status) Signal {
	return Signal{ID: id, Title: "T " + id, Category: "standards-and-guidance", Status: st,
		Summary: "summary", Sources: []string{"https://example.org/" + id}, LastReviewed: "2026-11-01"}
}

func TestAggregateUnreviewedNeverGreen(t *testing.T) {
	d := sig("d", Green)
	d.LastReviewed, d.NeedsReview = "", true
	if got := Aggregate([]Signal{sig("a", Green), d}); got != LevelUnreviewed {
		t.Fatalf("unreviewed draft gave %s, want UNREVIEWED", got)
	}
	if got := Aggregate([]Signal{sig("a", Alert), d}); got != LevelAlert {
		t.Fatalf("alert must not be hidden by drafts, got %s", got)
	}
	if got := Aggregate([]Signal{sig("a", Watch), sig("b", Watch), d}); got != LevelWatch {
		t.Fatalf("two watch must still show WATCH, got %s", got)
	}
	if got := Aggregate([]Signal{sig("a", Green), sig("b", Green)}); got != LevelGreen {
		t.Fatalf("all reviewed gave %s, want GREEN", got)
	}
}

func TestAggregate(t *testing.T) {
	g, w, a := Green, Watch, Alert
	cases := []struct {
		name string
		in   []Status
		want Level
	}{
		{"all green", []Status{g, g, g}, LevelGreen},
		{"single signal green", []Status{g}, LevelGreen},
		{"one watch stays green", []Status{g, w, g}, LevelGreen},
		{"two watch", []Status{w, g, w}, LevelWatch},
		{"all watch", []Status{w, w, w}, LevelWatch},
		{"one alert", []Status{g, g, a}, LevelAlert},
		{"alert beats watch", []Status{w, w, a}, LevelAlert},
		{"only alert", []Status{a}, LevelAlert},
		{"unknown status is alert", []Status{g, "purple"}, LevelAlert},
		{"empty status is alert", []Status{g, ""}, LevelAlert},
		{"empty list", nil, LevelGreen}, // Validate rejects empty lists; Aggregate itself is total
	}
	for _, c := range cases {
		var sigs []Signal
		for i, s := range c.in {
			sigs = append(sigs, sig(string(rune('a'+i)), s))
		}
		if got := Aggregate(sigs); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestStale(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	old, fresh, bad := sig("old", Green), sig("fresh", Green), sig("bad", Green)
	old.LastReviewed = "2026-03-01"
	fresh.LastReviewed = "2026-11-30"
	bad.LastReviewed = "garbage"
	got := Stale([]Signal{old, fresh, bad}, now)
	if len(got) != 2 || got[0] != "old" || got[1] != "bad" {
		t.Errorf("Stale = %v", got)
	}
}

func TestSignalValidation(t *testing.T) {
	good := Signals{SchemaVersion: 1, Notice: "n", Signals: []Signal{sig("a", Green)}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(s *Signals){
		"wrong schema":      func(s *Signals) { s.SchemaVersion = 2 },
		"empty list":        func(s *Signals) { s.Signals = nil },
		"bad id":            func(s *Signals) { s.Signals[0].ID = "Bad ID" },
		"duplicate id":      func(s *Signals) { s.Signals = append(s.Signals, s.Signals[0]) },
		"bad status":        func(s *Signals) { s.Signals[0].Status = "red" },
		"bad category":      func(s *Signals) { s.Signals[0].Category = "" },
		"empty title":       func(s *Signals) { s.Signals[0].Title = "" },
		"newline in title":  func(s *Signals) { s.Signals[0].Title = "a\nstatus: green" },
		"newline in notice": func(s *Signals) { s.Notice = "a\nb" },
		"no sources":        func(s *Signals) { s.Signals[0].Sources = nil },
		"javascript url":    func(s *Signals) { s.Signals[0].Sources = []string{"javascript:alert(1)"} },
		"space in url":      func(s *Signals) { s.Signals[0].Sources = []string{"https://a b"} },
		"bad date":          func(s *Signals) { s.Signals[0].LastReviewed = "2026-13-40" },
		"no date, reviewed": func(s *Signals) { s.Signals[0].LastReviewed = ""; s.Signals[0].NeedsReview = false },
		"too many sources":  func(s *Signals) { s.Signals[0].Sources = make([]string, MaxSources+1) },
		"invalid utf8":      func(s *Signals) { s.Signals[0].Summary = "\xff\xfe" },
	}
	for name, f := range mut {
		s := Signals{SchemaVersion: 1, Notice: "n", Signals: []Signal{sig("a", Green)}}
		f(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A draft nobody has reviewed has no review date, and counts as stale.
func TestUnreviewedDraftHasNoDate(t *testing.T) {
	d := sig("a", Green)
	d.LastReviewed, d.NeedsReview = "", true
	s := Signals{SchemaVersion: 1, Notice: "n", Signals: []Signal{d}}
	if err := s.Validate(); err != nil {
		t.Fatalf("unreviewed draft rejected: %v", err)
	}
	if got := Stale(s.Signals, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)); len(got) != 1 {
		t.Fatalf("unreviewed draft should be stale, got %v", got)
	}
}

func TestParseSignalsStrict(t *testing.T) {
	if _, err := ParseSignals([]byte(`{"schema_version":1,"notice":"","signals":[],"extra":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
	if _, err := ParseSignals([]byte(`nope`)); err == nil {
		t.Error("garbage accepted")
	}
}

// The signals shipped in the repository must always be valid, and a signal
// without a review date must be marked as needing review.
func TestShippedSignalsAreValid(t *testing.T) {
	s, err := ReadSignals("../../signals/signals.json")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s.Signals); n < 6 || n > 8 {
		t.Errorf("%d seed signals, want 6 to 8", n)
	}
	for _, sg := range s.Signals {
		if sg.LastReviewed == "" && !sg.NeedsReview {
			t.Errorf("signal %s has no review date and is not marked needs_review", sg.ID)
		}
		if sg.NeedsReview && sg.LastReviewed != "" {
			t.Errorf("signal %s is marked needs_review but has a review date", sg.ID)
		}
	}
}

func signedFeed(t testing.TB, st ...Status) (*Feed, *pqsig.PrivateKey) {
	t.Helper()
	sk, err := pqsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var sigs []Signal
	for i, s := range st {
		sigs = append(sigs, sig(string(rune('a'+i)), s))
	}
	f, err := NewFeed(sk, &Signals{SchemaVersion: 1, Notice: "informational", Signals: sigs},
		time.Date(2026, 12, 3, 9, 30, 0, 0, time.UTC), true)
	if err != nil {
		t.Fatal(err)
	}
	return f, sk
}

func TestFeedCanonicalForm(t *testing.T) {
	f, _ := signedFeed(t, Green, Watch)
	got, err := f.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want := "forelock-canary-feed-v1\n" +
		"generated_at: 2026-12-03T09:30:00Z\n" +
		"level: GREEN\n" +
		"notice: informational\n" +
		"signals: 2\n" +
		"signal: a\ntitle: T a\ncategory: standards-and-guidance\nstatus: green\nlast_reviewed: 2026-11-01\nneeds_review: false\nsummary: summary\nsources: 1\nsource: https://example.org/a\n" +
		"signal: b\ntitle: T b\ncategory: standards-and-guidance\nstatus: watch\nlast_reviewed: 2026-11-01\nneeds_review: false\nsummary: summary\nsources: 1\nsource: https://example.org/b\n"
	if string(got) != want {
		t.Errorf("canonical form:\n%s\nwant\n%s", got, want)
	}
}

func TestFeedSignVerifyRoundTrip(t *testing.T) {
	f, sk := signedFeed(t, Green, Watch, Watch)
	if f.Level != LevelWatch {
		t.Fatalf("level %s", f.Level)
	}
	data, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseFeed(data)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := back.Verify(sk.Public())
	if err != nil || !trusted {
		t.Fatalf("verify with pinned key: trusted=%v err=%v", trusted, err)
	}
	trusted, err = back.Verify(nil)
	if err != nil || trusted {
		t.Fatalf("verify with embedded key: trusted=%v err=%v", trusted, err)
	}
}

func TestFeedTamper(t *testing.T) {
	_, other := signedFeed(t, Green)
	tampers := map[string]func(f *Feed){
		"level lowered":         func(f *Feed) { f.Level = LevelGreen },
		"status lowered":        func(f *Feed) { f.Signals[1].Status = Green },
		"summary edited":        func(f *Feed) { f.Signals[0].Summary = "all fine" },
		"source swapped":        func(f *Feed) { f.Signals[0].Sources = []string{"https://evil.example/"} },
		"source added":          func(f *Feed) { f.Signals[0].Sources = append(f.Signals[0].Sources, "https://x.example/") },
		"review date edited":    func(f *Feed) { f.Signals[0].LastReviewed = "2026-12-01" },
		"needs_review cleared":  func(f *Feed) { f.Signals[0].NeedsReview = !f.Signals[0].NeedsReview },
		"notice edited":         func(f *Feed) { f.Notice = "guaranteed" },
		"time edited":           func(f *Feed) { f.GeneratedAt = f.GeneratedAt.Add(time.Hour) },
		"signal removed":        func(f *Feed) { f.Signals = f.Signals[:1] },
		"signals reordered":     func(f *Feed) { f.Signals[0], f.Signals[1] = f.Signals[1], f.Signals[0] },
		"signature bit flipped": func(f *Feed) { f.Signature = append([]byte(nil), f.Signature...); f.Signature[10] ^= 1 },
		"signature truncated":   func(f *Feed) { f.Signature = f.Signature[:64] },
		"signature removed":     func(f *Feed) { f.Signature = nil },
		"fingerprint swapped":   func(f *Feed) { f.SigningKey.Fingerprint = other.Public().Fingerprint() },
		"embedded key swapped": func(f *Feed) {
			f.SigningKey = SigningKey{Fingerprint: other.Public().Fingerprint(), PublicKey: other.Public().Bytes()}
		},
		"unknown level": func(f *Feed) { f.Level = "BLUE" },
	}
	for name, mut := range tampers {
		f, sk := signedFeed(t, Watch, Watch, Green)
		mut(f)
		if _, err := f.Verify(sk.Public()); err == nil {
			t.Errorf("%s (pinned): tampered feed verified", name)
		}
		if _, err := f.Verify(nil); err == nil {
			t.Errorf("%s (embedded key): tampered feed verified", name)
		}
	}

	f, _ := signedFeed(t, Green)
	if _, err := f.Verify(other.Public()); !errors.Is(err, ErrFeedKey) {
		t.Errorf("wrong pinned key: %v, want ErrFeedKey", err)
	}
	f.SigningKey.PublicKey = nil
	if _, err := f.Verify(nil); !errors.Is(err, ErrFeedNoKey) {
		t.Errorf("no key at all: %v, want ErrFeedNoKey", err)
	}
}

// A signer that signs a level inconsistent with the signals produces a feed
// that verifiers reject even though the signature is valid.
func TestFeedLevelMustMatchSignals(t *testing.T) {
	f, sk := signedFeed(t, Green, Watch, Watch)
	f.Level = LevelGreen
	msg, _ := f.Canonical()
	f.Signature, _ = sk.Sign(msg, []byte(FeedContext))
	if _, err := f.Verify(sk.Public()); !errors.Is(err, ErrFeedLevel) {
		t.Fatalf("err %v, want ErrFeedLevel", err)
	}
}

func TestFeedDomainSeparation(t *testing.T) {
	f, sk := signedFeed(t, Green)
	msg, _ := f.Canonical()
	other, _ := sk.Sign(msg, []byte("forelock-checkpoint-v1"))
	f.Signature = other
	if _, err := f.Verify(sk.Public()); !errors.Is(err, ErrFeedSignature) {
		t.Fatalf("signature under another context verified: %v", err)
	}
}

func TestParseFeedStrict(t *testing.T) {
	f, _ := signedFeed(t, Green)
	data, _ := f.Marshal()
	s := string(data)
	for name, in := range map[string]string{
		"unknown field": strings.Replace(s, `"level"`, `"extra": 1, "level"`, 1),
		"trailing":      s + "{}",
		"bad version":   strings.Replace(s, `"version": 1`, `"version": 9`, 1),
		"bad format":    strings.Replace(s, FeedFormat, "other", 1),
		"not json":      "x",
	} {
		if _, err := ParseFeed([]byte(in)); !errors.Is(err, ErrFeedFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNewFeedRefusesFutureReview(t *testing.T) {
	sk, _ := pqsig.GenerateKey()
	s := &Signals{SchemaVersion: 1, Notice: "", Signals: []Signal{sig("a", Green)}}
	s.Signals[0].LastReviewed = "2030-01-01"
	if _, err := NewFeed(sk, s, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), false); err == nil {
		t.Error("future review date accepted")
	}
}
