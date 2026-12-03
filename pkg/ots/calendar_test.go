package ots

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCalendar speaks the calendar protocol. POST /digest returns
//
//	append <salt>, sha256 -> pending(<its own URL>)
//
// and, once complete() is called, GET /timestamp/<commitment>, where the
// commitment is the message at the pending node (as in the real protocol),
// returns
//
//	prepend <pre>, sha256 -> bitcoin(height)
//
// Before that it answers 404 like a real calendar. The merkle root it will
// "commit to" is computed in the tests with crypto/sha256 directly.
type fakeCalendar struct {
	t      *testing.T
	srv    *httptest.Server
	salt   []byte
	pre    []byte
	height uint64

	mu        sync.Mutex
	done      bool
	submitted [][]byte
	// failure injection
	digestStatus int    // if non-zero, POST /digest answers it
	digestBody   []byte // if non-nil, POST /digest answers 200 with this body
	getBody      []byte // if non-nil, GET answers 200 with this body once done
}

func newFakeCalendar(t *testing.T) *fakeCalendar {
	c := &fakeCalendar{t: t, salt: []byte{0xca, 0xfe}, pre: []byte{0xbe, 0xef, 0x01}, height: 123456}
	c.srv = httptest.NewServer(http.HandlerFunc(c.handle))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *fakeCalendar) URL() string { return c.srv.URL }

func (c *fakeCalendar) complete() { c.mu.Lock(); c.done = true; c.mu.Unlock() }

func (c *fakeCalendar) handle(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.Header.Get("Accept") != "application/vnd.opentimestamps.v1" {
		c.t.Errorf("missing Accept header: %q", r.Header.Get("Accept"))
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/digest":
		body, _ := io.ReadAll(r.Body)
		if len(body) != 32 {
			http.Error(w, "bad digest", http.StatusBadRequest)
			return
		}
		c.submitted = append(c.submitted, body)
		if c.digestStatus != 0 {
			http.Error(w, "boom\nsecond line <script>", c.digestStatus)
			return
		}
		if c.digestBody != nil {
			w.Write(c.digestBody)
			return
		}
		p, err := NewPending(c.srv.URL)
		if err != nil {
			c.t.Error(err)
		}
		ts := &Timestamp{}
		ts.Then(OpAppend, c.salt).Then(OpSHA256, nil).AddAttestation(p)
		out, _ := MarshalTimestamp(ts)
		w.Write(out)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/timestamp/"):
		commit, err := hex.DecodeString(strings.TrimPrefix(r.URL.Path, "/timestamp/"))
		if err != nil || len(commit) != 32 {
			http.Error(w, "bad commitment", http.StatusBadRequest)
			return
		}
		if !c.done {
			http.Error(w, "Pending confirmation in Bitcoin blockchain", http.StatusNotFound)
			return
		}
		if c.getBody != nil {
			w.Write(c.getBody)
			return
		}
		bc, _ := NewBitcoin(c.height)
		ts := &Timestamp{}
		ts.Then(OpPrepend, c.pre).Then(OpSHA256, nil).AddAttestation(bc)
		out, _ := MarshalTimestamp(ts)
		w.Write(out)
	default:
		http.NotFound(w, r)
	}
}

// merkleRoot is the root the fake calendar's completed tree commits to for a
// submitted commitment, computed independently of the package.
func (c *fakeCalendar) merkleRoot(commit []byte) []byte {
	a := sha256.Sum256(append(bytes.Clone(commit), c.salt...))
	b := sha256.Sum256(append(bytes.Clone(c.pre), a[:]...))
	return b[:]
}

type fixedRand struct{}

func (fixedRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(i + 1)
	}
	return len(p), nil
}

func testDigest() []byte { return sum([]byte("checkpoint")) }

// expectedCommit is sha256(digest || 0x01..0x10), what the Stamper sends.
func expectedCommit(digest []byte) []byte {
	nonce := make([]byte, 16)
	fixedRand{}.Read(nonce)
	return sum(digest, nonce)
}

func TestStampPendingUpgradeVerify(t *testing.T) {
	cal := newFakeCalendar(t)
	digest := testDigest()
	st := &Stamper{Calendars: []string{cal.URL()}, Rand: fixedRand{}}
	f, results, err := st.Stamp(context.Background(), digest)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("results %+v", results)
	}
	// The calendar saw the blinded commitment, not the digest.
	commit := expectedCommit(digest)
	if len(cal.submitted) != 1 || !bytes.Equal(cal.submitted[0], commit) || bytes.Equal(cal.submitted[0], digest) {
		t.Fatalf("calendar received %x, want %x", cal.submitted, commit)
	}

	// The pending file round-trips and verifies as pending, never confirmed.
	raw, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	f, err = Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := f.Check(digest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Kind != KindPending || rep.Findings[0].Attestation.URI() != cal.URL() || rep.Confirmed != 0 {
		t.Fatalf("report %+v", rep)
	}
	if !bytes.Equal(rep.Findings[0].Msg, sum(commit, cal.salt)) {
		t.Fatal("pending leaf message differs from the hand-computed one")
	}

	// Upgrade before the calendar has it: file untouched.
	up := &Upgrader{Allow: []string{cal.URL()}}
	items, changed, err := up.Upgrade(context.Background(), f)
	if err != nil || changed || len(items) != 1 || items[0].Status != StatusPending {
		t.Fatalf("not-ready upgrade: %+v changed=%v err=%v", items, changed, err)
	}
	if after, _ := f.Marshal(); !bytes.Equal(after, raw) {
		t.Fatal("file changed although nothing completed")
	}

	// Calendar completes: pending replaced by Bitcoin attestation.
	cal.complete()
	items, changed, err = up.Upgrade(context.Background(), f)
	if err != nil || !changed || len(items) != 1 || items[0].Status != StatusUpgraded {
		t.Fatalf("upgrade: %+v changed=%v err=%v", items, changed, err)
	}
	raw2, _ := f.Marshal()
	f2, err := Parse(raw2)
	if err != nil {
		t.Fatal(err)
	}
	root := cal.merkleRoot(commit)

	// No evidence: Bitcoin attestation present but NOT confirmed.
	rep, err = f2.Check(digest, nil)
	if err != nil || len(rep.Findings) != 1 || rep.Findings[0].Kind != KindBitcoin || rep.Confirmed != 0 {
		t.Fatalf("report without evidence: %+v err=%v", rep, err)
	}
	if got := rep.Findings[0].ExpectedMerkleRoot(); got != InternalToDisplay(root) {
		t.Fatalf("expected root %s, want %s", got, InternalToDisplay(root))
	}
	if rep.Findings[0].Attestation.Height() != cal.height {
		t.Fatal("height")
	}

	// Matching evidence confirms (with and without a height).
	var ev Evidence
	copy(ev.MerkleRoot[:], root)
	ev.Source = "test"
	rep, _ = f2.Check(digest, []Evidence{ev})
	if rep.Confirmed != 1 || !rep.Findings[0].Confirmed {
		t.Fatalf("not confirmed: %+v", rep)
	}
	h := cal.height
	ev.Height = &h
	if rep, _ = f2.Check(digest, []Evidence{ev}); rep.Confirmed != 1 {
		t.Fatal("height-qualified evidence rejected")
	}
	h2 := cal.height + 1
	ev.Height = &h2
	if rep, _ = f2.Check(digest, []Evidence{ev}); rep.Confirmed != 0 {
		t.Fatal("evidence for another height confirmed")
	}
	// The same root in the wrong byte order must not confirm.
	var rev Evidence
	for i := range root {
		rev.MerkleRoot[31-i] = root[i]
	}
	if rep, _ = f2.Check(digest, []Evidence{rev}); rep.Confirmed != 0 {
		t.Fatal("byte-reversed root confirmed")
	}

	// A different checkpoint digest is refused outright.
	other := bytes.Clone(digest)
	other[5] ^= 0x40
	if _, err := f2.Check(other, nil); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("got %v", err)
	}
}

func TestTamperedHashPath(t *testing.T) {
	cal := newFakeCalendar(t)
	digest := testDigest()
	st := &Stamper{Calendars: []string{cal.URL()}, Rand: fixedRand{}}
	f, _, err := st.Stamp(context.Background(), digest)
	if err != nil {
		t.Fatal(err)
	}
	cal.complete()
	if _, _, err := (&Upgrader{Allow: []string{cal.URL()}}).Upgrade(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	raw, _ := f.Marshal()
	var ev Evidence
	copy(ev.MerkleRoot[:], cal.merkleRoot(expectedCommit(digest)))
	if rep, _ := f.Check(digest, []Evidence{ev}); rep.Confirmed != 1 {
		t.Fatal("untampered file does not confirm")
	}

	// Flip every single byte after the header in turn. Each result either
	// fails to parse, or no longer confirms, or (only when a byte outside the
	// hash path changed, i.e. the attestation's height) still parses to the
	// same message.
	hdr := len(magic) + 2 + 32
	confirmedWithChange := 0
	for i := hdr; i < len(raw); i++ {
		m := bytes.Clone(raw)
		m[i] ^= 0x01
		g, err := Parse(m)
		if err != nil {
			continue
		}
		rep, err := g.Check(digest, []Evidence{ev})
		if err != nil {
			t.Fatalf("byte %d: %v", i, err)
		}
		if rep.Confirmed != 0 {
			confirmedWithChange++
			// Only the height varint is allowed to change without breaking the path.
			if len(rep.Findings) != 1 || rep.Findings[0].Attestation.Height() == cal.height {
				t.Fatalf("flipping byte %d still confirms with an unchanged attestation", i)
			}
		}
	}
	if confirmedWithChange > 3 {
		t.Fatalf("%d byte flips kept the confirmation", confirmedWithChange)
	}
	// With a height-qualified evidence, even a height change is caught.
	h := cal.height
	ev.Height = &h
	for i := hdr; i < len(raw); i++ {
		m := bytes.Clone(raw)
		m[i] ^= 0x01
		if g, err := Parse(m); err == nil {
			if rep, _ := g.Check(digest, []Evidence{ev}); rep.Confirmed != 0 {
				t.Fatalf("flipping byte %d still confirms against the pinned height", i)
			}
		}
	}
	// Tampering with the stamped digest in the header is a mismatch.
	m := bytes.Clone(raw)
	m[hdr-1] ^= 0x01
	g, err := Parse(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Check(digest, nil); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("got %v", err)
	}
	// And if someone fixes the header digest to match, the path no longer
	// leads to the real root.
	if rep, err := g.Check(g.Digest, []Evidence{ev}); err != nil || rep.Confirmed != 0 {
		t.Fatalf("retargeted proof confirmed: %v %+v", err, rep)
	}
}

func TestStampErrors(t *testing.T) {
	good := newFakeCalendar(t)
	bad := newFakeCalendar(t)
	bad.digestStatus = http.StatusInternalServerError
	garbage := newFakeCalendar(t)
	garbage.digestBody = []byte{0x42, 0x42}
	empty := newFakeCalendar(t)
	empty.digestBody = []byte{}
	huge := newFakeCalendar(t)
	huge.digestBody = bytes.Repeat([]byte{0xff}, MaxResponse+10)
	// A tree whose message handling is unsupported (ripemd160) is rejected.
	rip := newFakeCalendar(t)
	{
		ts := &Timestamp{}
		p, _ := NewPending("https://x.example")
		ts.Then(OpRIPEMD160, nil).AddAttestation(p)
		rip.digestBody, _ = MarshalTimestamp(ts)
	}

	ctx := context.Background()
	cases := []struct {
		name  string
		cals  []string
		minOK int
		ok    bool
	}{
		{"one good", []string{good.URL()}, 0, true},
		{"good and 500", []string{bad.URL(), good.URL()}, 0, true},
		{"only 500", []string{bad.URL()}, 0, false},
		{"garbage body", []string{garbage.URL()}, 0, false},
		{"empty body", []string{empty.URL()}, 0, false},
		{"oversized body", []string{huge.URL()}, 0, false},
		{"unsupported op", []string{rip.URL()}, 0, false},
		{"min 2 with one failing", []string{good.URL(), bad.URL()}, 2, false},
		{"min exceeds configured", []string{good.URL()}, 2, false},
		{"unreachable", []string{"http://127.0.0.1:1"}, 0, false},
		{"not a URL", []string{"ftp://x"}, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, results, err := (&Stamper{Calendars: c.cals, MinOK: c.minOK, Timeout: 2 * time.Second}).Stamp(ctx, testDigest())
			if c.ok != (err == nil) {
				t.Fatalf("err = %v", err)
			}
			if err == nil {
				if _, perr := f.Leaves(); len(perr) > 0 {
					t.Fatal(perr)
				}
				if _, err := f.Marshal(); err != nil {
					t.Fatal(err)
				}
			} else if strings.ContainsAny(err.Error(), "<>") {
				t.Fatalf("server-supplied text leaked unsanitised: %v", err)
			}
			_ = results
		})
	}
}

func TestStampTimeoutDoesNotBlock(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body) // lets the server notice the client going away
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)
	good := newFakeCalendar(t)
	start := time.Now()
	f, results, err := (&Stamper{Calendars: []string{slow.URL, good.URL()}, Timeout: 200 * time.Millisecond}).Stamp(context.Background(), testDigest())
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("stamping took %v despite a 200ms timeout", d)
	}
	if results[0].Err == nil || results[1].Err != nil {
		t.Fatalf("results %+v", results)
	}
	if rep, _ := f.Check(testDigest(), nil); len(rep.Findings) != 1 {
		t.Fatal("expected only the good calendar's attestation")
	}
	// A cancelled context stops everything.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := (&Stamper{Calendars: []string{good.URL()}}).Stamp(ctx, testDigest()); err == nil {
		t.Fatal("cancelled context stamped")
	}
}

func TestStampTwoCalendarsBothAttested(t *testing.T) {
	a, b := newFakeCalendar(t), newFakeCalendar(t)
	b.salt = []byte{0x77}
	f, _, err := (&Stamper{Calendars: []string{a.URL(), b.URL()}, Rand: fixedRand{}}).Stamp(context.Background(), testDigest())
	if err != nil {
		t.Fatal(err)
	}
	rep, _ := f.Check(testDigest(), nil)
	if len(rep.Findings) != 2 {
		t.Fatalf("findings %d", len(rep.Findings))
	}
	// Both calendars share the nonce+sha256 prefix: one tip, two branches.
	if len(f.Timestamp.Steps) != 1 {
		t.Fatalf("expected a single nonce branch, got %d", len(f.Timestamp.Steps))
	}
	// Completing both and upgrading handles each pending attestation.
	a.complete()
	b.complete()
	items, changed, err := (&Upgrader{Allow: []string{a.URL(), b.URL()}}).Upgrade(context.Background(), f)
	if err != nil || !changed || len(items) != 2 {
		t.Fatalf("%+v %v %v", items, changed, err)
	}
	rep, _ = f.Check(testDigest(), nil)
	for _, fd := range rep.Findings {
		if fd.Kind != KindBitcoin {
			t.Fatalf("still pending: %v", fd.Attestation)
		}
	}
}

func TestUpgradeCases(t *testing.T) {
	ctx := context.Background()
	digest := testDigest()
	stamp := func(cal *fakeCalendar) *File {
		f, _, err := (&Stamper{Calendars: []string{cal.URL()}, Rand: fixedRand{}}).Stamp(ctx, digest)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}

	t.Run("calendar not allowed is not contacted", func(t *testing.T) {
		cal := newFakeCalendar(t)
		cal.complete()
		f := stamp(cal)
		before, _ := f.Marshal()
		items, changed, err := (&Upgrader{}).Upgrade(ctx, f) // default patterns do not match 127.0.0.1
		if err != nil || changed || len(items) != 1 || items[0].Status != StatusSkipped {
			t.Fatalf("%+v %v %v", items, changed, err)
		}
		if after, _ := f.Marshal(); !bytes.Equal(before, after) {
			t.Fatal("file changed")
		}
	})
	t.Run("server error keeps the file", func(t *testing.T) {
		cal := newFakeCalendar(t)
		f := stamp(cal)
		before, _ := f.Marshal()
		cal.srv.Close()
		items, changed, err := (&Upgrader{Allow: []string{cal.URL()}, Timeout: time.Second}).Upgrade(ctx, f)
		if err != nil || changed || items[0].Status != StatusError {
			t.Fatalf("%+v %v %v", items, changed, err)
		}
		if after, _ := f.Marshal(); !bytes.Equal(before, after) {
			t.Fatal("file changed")
		}
	})
	t.Run("garbage completed reply is rejected", func(t *testing.T) {
		cal := newFakeCalendar(t)
		f := stamp(cal)
		before, _ := f.Marshal()
		cal.getBody = []byte{0xde, 0xad}
		cal.complete()
		items, changed, _ := (&Upgrader{Allow: []string{cal.URL()}}).Upgrade(ctx, f)
		if changed || items[0].Status != StatusError {
			t.Fatalf("%+v %v", items, changed)
		}
		if after, _ := f.Marshal(); !bytes.Equal(before, after) {
			t.Fatal("file changed")
		}
	})
	t.Run("reply with only another pending attestation is merged, original kept", func(t *testing.T) {
		cal := newFakeCalendar(t)
		f := stamp(cal)
		p, _ := NewPending("https://other.example")
		ts := &Timestamp{}
		ts.AddAttestation(p)
		cal.getBody, _ = MarshalTimestamp(ts)
		cal.complete()
		items, changed, _ := (&Upgrader{Allow: []string{cal.URL()}}).Upgrade(ctx, f)
		if !changed || items[0].Status != StatusPartial {
			t.Fatalf("%+v %v", items, changed)
		}
		rep, _ := f.Check(digest, nil)
		if len(rep.Findings) != 2 {
			t.Fatalf("want original and new pending, got %d", len(rep.Findings))
		}
	})
	t.Run("a file naming a hostile calendar does not reach it", func(t *testing.T) {
		var hits int
		var mu sync.Mutex
		evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits++
			mu.Unlock()
		}))
		t.Cleanup(evil.Close)
		f, _ := NewFile(digest)
		p, _ := NewPending(evil.URL)
		f.Timestamp.AddAttestation(p)
		items, _, _ := (&Upgrader{}).Upgrade(ctx, f)
		mu.Lock()
		defer mu.Unlock()
		if hits != 0 || items[0].Status != StatusSkipped {
			t.Fatalf("hits=%d items=%+v", hits, items)
		}
	})
}

func TestAllowed(t *testing.T) {
	cases := []struct {
		uri  string
		want bool
	}{
		{"https://alice.btc.calendar.opentimestamps.org", true},
		{"https://alice.btc.calendar.opentimestamps.org/", true},
		{"https://finney.calendar.eternitywall.com", true},
		{"http://alice.btc.calendar.opentimestamps.org", false},
		{"https://calendar.opentimestamps.org.evil.example", false},
		{"https://evil.example/alice.calendar.opentimestamps.org", false},
		{"https://user@alice.btc.calendar.opentimestamps.org", false},
		{"https://alice.btc.calendar.opentimestamps.org:8443", false},
		{"https://alice.btc.calendar.opentimestamps.org/x", false},
		{"https://alice.btc.calendar.opentimestamps.org?x=1", false},
		{"", false},
	}
	for _, c := range cases {
		if got := allowed(DefaultCalendarPatterns, c.uri); got != c.want {
			t.Errorf("allowed(%q) = %v", c.uri, got)
		}
	}
}

func TestRedirectPolicy(t *testing.T) {
	target := newFakeCalendar(t)
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL()+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redir.Close)
	// httptest servers are plain http on 127.0.0.1: any redirect is refused.
	if _, err := (&Calendar{URL: redir.URL}).Submit(context.Background(), make([]byte, 32)); err == nil {
		t.Fatal("redirect was followed")
	}
	if len(target.submitted) != 0 {
		t.Fatal("redirect target was contacted")
	}
}

func TestSanitise(t *testing.T) {
	if got := sanitise([]byte("ok 1\n<b>x</b>")); got != "ok 1__b_x__b_" {
		t.Fatalf("%q", got)
	}
	if got := sanitise(bytes.Repeat([]byte("a"), 500)); len(got) != 160 {
		t.Fatal(len(got))
	}
}
