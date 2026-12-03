package anchor

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/ots"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

// pendingCalendar answers POST /digest with a pending attestation for itself.
func pendingCalendar(t *testing.T, hits *atomic.Int32) *httptest.Server {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		p, _ := ots.NewPending(srv.URL)
		ts := &ots.Timestamp{}
		ts.Then(ots.OpAppend, []byte{0xaa}).Then(ots.OpSHA256, nil).AddAttestation(p)
		out, _ := ots.MarshalTimestamp(ts)
		w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testCheckpoint(t *testing.T) (witness.CosignedCheckpoint, *pqsig.PublicKey) {
	t.Helper()
	sk, err := pqsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.Public()
	cp, err := log.SignCheckpoint(sk, log.Checkpoint{
		Origin: "forelock-log/test", TreeSize: 3, RootHash: merkle.Hash{1, 2, 3},
		Timestamp: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	return witness.CosignedCheckpoint{Checkpoint: cp}, pk
}

func TestCheckpointDigest(t *testing.T) {
	cc, _ := testCheckpoint(t)
	d, err := CheckpointDigest(cc.Checkpoint.Checkpoint)
	if err != nil || len(d) != 32 {
		t.Fatal(err)
	}
	want := "forelock-checkpoint-v1\nforelock-log/test\n3\n0102030000000000000000000000000000000000000000000000000000000000\n2026-12-03T10:00:00Z\n"
	canon, _ := cc.Checkpoint.Canonical()
	if string(canon) != want {
		t.Fatalf("canonical form changed:\n%q", canon)
	}
	cc.Checkpoint.TreeSize++
	d2, _ := CheckpointDigest(cc.Checkpoint.Checkpoint)
	if bytes.Equal(d, d2) {
		t.Fatal("digest does not depend on the tree size")
	}
	if _, err := CheckpointDigest(log.Checkpoint{Origin: "bad origin"}); err == nil {
		t.Fatal("invalid checkpoint accepted")
	}
}

func TestOTSPublish(t *testing.T) {
	var hits atomic.Int32
	cal := pendingCalendar(t, &hits)
	cc, pk := testCheckpoint(t)
	dir := filepath.Join(t.TempDir(), "sub")
	var a Anchorer = &OTS{Dir: dir, Stamper: ots.Stamper{Calendars: []string{cal.URL}}, LogKey: pk}

	loc, err := a.Publish(context.Background(), cc)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := CheckpointDigest(cc.Checkpoint.Checkpoint)
	path := filepath.Join(dir, OTSFileName(digest))
	if !strings.HasPrefix(loc, path) || !strings.HasSuffix(OTSFileName(digest), ".ots") || len(OTSFileName(digest)) != 64+4 {
		t.Fatalf("location %q", loc)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := ots.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := f.Check(digest, nil)
	if err != nil || len(rep.Findings) != 1 || rep.Findings[0].Kind != ots.KindPending {
		t.Fatalf("%v %+v", err, rep)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("leftover files: %v", entries)
	}

	// Idempotent: no second network call, no error.
	n := hits.Load()
	loc, err = a.Publish(context.Background(), cc)
	if err != nil || !strings.Contains(loc, "already stamped") || hits.Load() != n {
		t.Fatalf("second publish: %q %v (hits %d -> %d)", loc, err, n, hits.Load())
	}

	// A corrupt sidecar is not overwritten.
	os.WriteFile(path, []byte("junk"), 0o644)
	if _, err := a.Publish(context.Background(), cc); err == nil {
		t.Fatal("overwrote or ignored a corrupt sidecar")
	}
}

func TestOTSPublishRefusals(t *testing.T) {
	var hits atomic.Int32
	cal := pendingCalendar(t, &hits)
	cc, _ := testCheckpoint(t)
	osk, _ := pqsig.GenerateKey()
	other := osk.Public()
	dir := t.TempDir()
	a := &OTS{Dir: dir, Stamper: ots.Stamper{Calendars: []string{cal.URL}}, LogKey: other}
	if _, err := a.Publish(context.Background(), cc); err == nil || hits.Load() != 0 {
		t.Fatalf("checkpoint signed by another key was stamped: %v", err)
	}
	// No calendar reachable: an error, and no file.
	b := &OTS{Dir: dir, Stamper: ots.Stamper{Calendars: []string{"http://127.0.0.1:1"}, Timeout: time.Second}}
	if _, err := b.Publish(context.Background(), cc); err == nil {
		t.Fatal("stamped with no calendar")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files written on failure: %v", entries)
	}
}

// slowAnchorer blocks until released.
type slowAnchorer struct{ release chan struct{} }

func (slowAnchorer) Name() string { return "slow" }
func (s slowAnchorer) Publish(context.Context, witness.CosignedCheckpoint) (string, error) {
	<-s.release
	return "loc", errors.New("calendar down")
}

func TestAsyncDoesNotBlock(t *testing.T) {
	rel := make(chan struct{})
	type res struct {
		name, loc string
		err       error
	}
	done := make(chan res, 1)
	a := &Async{Inner: slowAnchorer{rel}, OnDone: func(n, l string, e error) { done <- res{n, l, e} }}
	start := time.Now()
	loc, err := a.Publish(context.Background(), witness.CosignedCheckpoint{})
	if err != nil || time.Since(start) > time.Second || loc == "" {
		t.Fatalf("Publish blocked or failed: %q %v", loc, err)
	}
	select {
	case <-done:
		t.Fatal("finished before release")
	default:
	}
	close(rel)
	a.Wait()
	if r := <-done; r.name != "slow" || r.err == nil {
		t.Fatalf("%+v", r)
	}
	var _ Anchorer = a
}
