package cosigner_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghost1412/forelock/internal/cosigner"
	"github.com/ghost1412/forelock/internal/server"
	"github.com/ghost1412/forelock/pkg/anchor"
	"github.com/ghost1412/forelock/pkg/hashing"
	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/proof"
	"github.com/ghost1412/forelock/pkg/witness"
)

const fast = 10 * time.Millisecond

func entry(s string) log.Entry {
	return log.Entry{Type: log.TypeFile, Artifact: log.Artifact{Digests: hashing.SumBytes([]byte(s)), Size: int64(len(s))}}
}

type testWitness struct {
	w   *witness.Witness
	srv *httptest.Server
	pub *pqsig.PublicKey
}

func newWitness(t *testing.T, logKey *pqsig.PublicKey) *testWitness {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "w")
	if _, err := witness.Init(dir, logKey, ""); err != nil {
		t.Fatal(err)
	}
	w, err := witness.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	srv := httptest.NewServer(server.NewWitness(w, nil))
	t.Cleanup(srv.Close)
	return &testWitness{w: w, srv: srv, pub: w.PublicKey()}
}

type testLog struct {
	dir string
	pk  *pqsig.PublicKey
	log *log.Log
	cos *cosigner.Cosigner
	srv *httptest.Server
	cl  *anchor.Client
}

// startLog runs a log server whose witnesses are urls.
func startLog(t *testing.T, dir string, pk *pqsig.PublicKey, urls ...string) *testLog {
	t.Helper()
	l, err := log.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cos, err := cosigner.New(l, dir, urls, cosigner.Options{Interval: fast})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cos.Run(ctx); close(done) }()
	srv := httptest.NewServer(server.New(l, nil, server.WithCosigner(cos)))
	tl := &testLog{dir: dir, pk: pk, log: l, cos: cos, srv: srv, cl: &anchor.Client{BaseURL: srv.URL}}
	t.Cleanup(func() {
		srv.Close()
		cancel()
		<-done
		cos.Close()
		l.Close()
	})
	return tl
}

func newLogDir(t *testing.T) (string, *pqsig.PublicKey) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "log")
	pk, err := log.Init(dir, "witness-test/log")
	if err != nil {
		t.Fatal(err)
	}
	return dir, pk
}

func anchorOne(t *testing.T, tl *testLog, content string, min int) *proof.Bundle {
	t.Helper()
	e := entry(content)
	bundles, err := anchor.Anchor(context.Background(), tl.cl, []log.Entry{e}, anchor.Options{TrustedKey: tl.pk, EmbedKey: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := anchor.WaitWitnesses(context.Background(), tl.cl, bundles, anchor.WitnessOptions{
		MinWitnesses: min, Timeout: 10 * time.Second, Poll: fast, TrustedKey: tl.pk,
	}); err != nil {
		t.Fatal(err)
	}
	return bundles[0]
}

func TestEndToEndLogWithThreeWitnesses(t *testing.T) {
	dir, pk := newLogDir(t)
	ws := []*testWitness{newWitness(t, pk), newWitness(t, pk), newWitness(t, pk)}
	tl := startLog(t, dir, pk, ws[0].srv.URL, ws[1].srv.URL, ws[2].srv.URL)

	var keys []*pqsig.PublicKey
	for _, w := range ws {
		keys = append(keys, w.pub)
	}

	b := anchorOne(t, tl, "contract A", 3)
	if b.Version != proof.Version2 || len(b.Cosignatures) != 3 {
		t.Fatalf("bundle v%d with %d cosignatures", b.Version, len(b.Cosignatures))
	}
	want := proof.ExpectFromEntry(entry("contract A"))
	for k := 1; k <= 3; k++ {
		res, err := proof.Verify(b, want, proof.Options{TrustedKey: pk, WitnessKeys: keys, Quorum: k})
		if err != nil {
			t.Fatalf("quorum %d: %v", k, err)
		}
		if len(res.Witnesses) != 3 {
			t.Errorf("quorum %d: %d valid witnesses", k, len(res.Witnesses))
		}
	}
	if _, err := proof.Verify(b, want, proof.Options{TrustedKey: pk, WitnessKeys: keys, Quorum: 4}); !errors.Is(err, proof.ErrQuorumConfig) {
		t.Errorf("K>n: %v", err)
	}

	// The proof survives a round trip through the file format.
	data, _ := b.Marshal()
	back, err := proof.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proof.Verify(back, want, proof.Options{TrustedKey: pk, WitnessKeys: keys, Quorum: 3}); err != nil {
		t.Fatal(err)
	}

	// Tampering with a cosignature, or trusting the wrong witness, fails.
	back.Cosignatures[0].Signature[5] ^= 1
	if _, err := proof.Verify(back, want, proof.Options{TrustedKey: pk, WitnessKeys: keys, Quorum: 3}); !errors.Is(err, proof.ErrQuorum) {
		t.Errorf("forged cosignature: %v", err)
	}
	other := newWitness(t, pk)
	if _, err := proof.Verify(b, want, proof.Options{TrustedKey: pk, WitnessKeys: []*pqsig.PublicKey{other.pub}, Quorum: 1}); !errors.Is(err, proof.ErrQuorum) {
		t.Errorf("wrong witness key: %v", err)
	}

	// Many quick appends: witnesses only cosign the newest checkpoint, so
	// older receipts are re-based. Every proof must still verify with K=3.
	var bundles []*proof.Bundle
	for i := 0; i < 6; i++ {
		bundles = append(bundles, anchorOne(t, tl, fmt.Sprintf("burst %d", i), 3))
	}
	for i, b := range bundles {
		w := proof.ExpectFromEntry(entry(fmt.Sprintf("burst %d", i)))
		if _, err := proof.Verify(b, w, proof.Options{TrustedKey: pk, WitnessKeys: keys, Quorum: 3}); err != nil {
			t.Errorf("burst %d: %v", i, err)
		}
	}

	// The witnesses ended up at the log's latest checkpoint.
	latest := tl.log.Checkpoint()
	waitFor(t, func() bool {
		for _, s := range tl.cos.Status() {
			if s.CosignedSize != latest.TreeSize {
				return false
			}
		}
		return true
	})
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(fast) {
		if cond() {
			return
		}
	}
	t.Fatal("condition not reached in time")
}

// A dead witness must not block appending; it is reported, retried, and
// catches up when it returns.
func TestWitnessFailureDoesNotBlockAppending(t *testing.T) {
	dir, pk := newLogDir(t)
	good := newWitness(t, pk)
	flaky := newWitness(t, pk)
	var down atomic.Bool
	down.Store(true)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		flaky.srv.Config.Handler.ServeHTTP(w, r)
	}))
	defer proxy.Close()
	tl := startLog(t, dir, pk, good.srv.URL, proxy.URL)

	b := anchorOne(t, tl, "while one witness is down", 1)
	if len(b.Cosignatures) != 1 {
		t.Fatalf("%d cosignatures, want 1 (only the healthy witness)", len(b.Cosignatures))
	}
	waitFor(t, func() bool {
		for _, s := range tl.cos.Status() {
			if s.URL == proxy.URL && s.LastError != "" && s.ConsecutiveFailures > 0 {
				return true
			}
		}
		return false
	})
	resp, err := http.Get(tl.srv.URL + "/v1/witnesses")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "last_error") {
		t.Errorf("/v1/witnesses does not report the failure: %s", body)
	}

	// Asking for two witnesses times out, and nothing was modified.
	e := entry("needs two")
	bundles, err := anchor.Anchor(context.Background(), tl.cl, []log.Entry{e}, anchor.Options{TrustedKey: pk})
	if err != nil {
		t.Fatal(err)
	}
	err = anchor.WaitWitnesses(context.Background(), tl.cl, bundles, anchor.WitnessOptions{MinWitnesses: 2, Timeout: 200 * time.Millisecond, Poll: fast})
	if !errors.Is(err, anchor.ErrWitnessTimeout) {
		t.Fatalf("err %v, want ErrWitnessTimeout", err)
	}
	if bundles[0].Version != proof.Version1 {
		t.Error("bundle was modified despite the timeout")
	}

	// The witness comes back and catches up.
	down.Store(false)
	b2 := anchorOne(t, tl, "after recovery", 2)
	if len(b2.Cosignatures) != 2 {
		t.Fatalf("%d cosignatures after recovery", len(b2.Cosignatures))
	}
}

// Split view: the same log key and origin presents a forked history to a
// witness that followed the original. The witness refuses; the fork never
// gets a cosignature, and the failure is visible.
func TestWitnessRefusesForkedLog(t *testing.T) {
	dir, pk := newLogDir(t)
	w := newWitness(t, pk)

	honest := startLog(t, dir, pk, w.srv.URL)
	for i := 0; i < 3; i++ {
		anchorOne(t, honest, fmt.Sprintf("shared %d", i), 1)
	}
	// Fork: copy the log directory as it is now (without the cosignature
	// store), then append different entries to the copy.
	forkDir := filepath.Join(t.TempDir(), "fork")
	if err := os.MkdirAll(forkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{log.FileConfig, log.FileKey, log.FilePub, log.FileEntries, log.FileCheckpoints} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(forkDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The honest history moves on and the witness follows it.
	for i := 0; i < 2; i++ {
		anchorOne(t, honest, fmt.Sprintf("honest later %d", i), 1)
	}
	size := honest.log.Checkpoint().TreeSize
	waitFor(t, func() bool { return honest.cos.Status()[0].CosignedSize == size })

	// The operator presents a different history to the same witness: it
	// shares the first 3 entries, then diverges and grows past the
	// witness's last cosigned size.
	fork := startLog(t, forkDir, pk, w.srv.URL)
	var evil []log.Entry
	for i := uint64(0); i < size; i++ {
		evil = append(evil, entry(fmt.Sprintf("evil %d", i)))
	}
	if _, err := fork.log.Append(evil); err != nil {
		t.Fatal(err)
	}
	fork.cos.Notify()
	waitFor(t, func() bool {
		s := fork.cos.Status()[0]
		return strings.Contains(s.LastError, "409") && s.ConsecutiveFailures > 0
	})
	st := fork.cos.Status()[0]
	if st.CosignedSize != 0 {
		t.Errorf("the forked log was cosigned (size %d)", st.CosignedSize)
	}
	if !strings.Contains(st.LastError, "409") {
		t.Errorf("fork refusal not reported as a refusal: %s", st.LastError)
	}
	if _, ok := fork.cos.Find(0, 1); ok {
		t.Error("forked log holds a cosignature")
	}
	// The witness is unharmed and still serves the honest log.
	b := anchorOne(t, honest, "honest again", 1)
	if _, err := proof.Verify(b, proof.ExpectFromEntry(entry("honest again")), proof.Options{TrustedKey: pk, WitnessKeys: []*pqsig.PublicKey{w.pub}, Quorum: 1}); err != nil {
		t.Fatal(err)
	}
}

func TestCosignaturesArePersistedNextToTheCheckpoints(t *testing.T) {
	dir, pk := newLogDir(t)
	w := newWitness(t, pk)
	tl := startLog(t, dir, pk, w.srv.URL)
	anchorOne(t, tl, "persist me", 1)
	size := tl.log.Checkpoint().TreeSize
	waitFor(t, func() bool { return tl.cos.Status()[0].CosignedSize == size })

	data, err := os.ReadFile(filepath.Join(dir, cosigner.FileCosignatures))
	if err != nil || len(data) == 0 {
		t.Fatalf("no cosignature file: %v", err)
	}
	// A new Cosigner over the same directory serves them without any witness.
	l2dir := dir
	tl.srv.Close() // stop using the first instance; open a read-only view
	cos2, err := cosigner.New(tl.log, l2dir, nil, cosigner.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer cos2.Close()
	cc, ok := cos2.Find(size, 1)
	if !ok || len(cc.Cosignatures) != 1 {
		t.Fatalf("reloaded store: %+v %v", cc, ok)
	}
	if err := cc.Cosignatures[0].Verify(cc.Checkpoint.Checkpoint, w.pub); err != nil {
		t.Fatal(err)
	}
}

func TestServerEndpointsWithoutWitnesses(t *testing.T) {
	dir, _ := newLogDir(t)
	l, err := log.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	srv := httptest.NewServer(server.New(l, nil))
	defer srv.Close()
	c := &anchor.Client{BaseURL: srv.URL}
	if _, err := c.Cosigned(context.Background(), 0, 1, nil); !errors.Is(err, anchor.ErrNoWitnesses) {
		t.Fatalf("err %v, want ErrNoWitnesses", err)
	}
	// And WaitWitnesses fails fast with a clear error instead of timing out.
	start := time.Now()
	b, _ := anchor.Anchor(context.Background(), c, []log.Entry{entry("x")}, anchor.Options{})
	err = anchor.WaitWitnesses(context.Background(), c, b, anchor.WitnessOptions{Timeout: 5 * time.Second, Poll: fast})
	if !errors.Is(err, anchor.ErrNoWitnesses) || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}

func TestWitnessHTTPErrors(t *testing.T) {
	dir, pk := newLogDir(t)
	w := newWitness(t, pk)
	_ = dir
	post := func(body string) (int, string) {
		resp, err := http.Post(w.srv.URL+"/v1/cosign", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content type %q", ct)
		}
		return resp.StatusCode, string(b)
	}
	if code, _ := post("not json"); code != 400 {
		t.Errorf("bad json: %d", code)
	}
	if code, _ := post(`{"checkpoint":{},"consistency_proof":[],"extra":1}`); code != 400 {
		t.Errorf("unknown field: %d", code)
	}
	if code, _ := post(`{"checkpoint":{"origin":"x","tree_size":0,"root_hash":"` + strings.Repeat("0", 64) + `","timestamp":"2026-01-01T00:00:00Z","signature":""},"consistency_proof":[]}`); code != 422 {
		t.Errorf("unsigned checkpoint: %d", code)
	}
	if code, _ := post(`{} {}`); code != 400 {
		t.Errorf("trailing data: %d", code)
	}
	if code, _ := post(`{"x":"` + strings.Repeat("a", 2<<20) + `"}`); code != 413 {
		t.Errorf("oversized: %d", code)
	}
	resp, err := http.Get(w.srv.URL + "/v1/cosign")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 405 || resp.Header.Get("Allow") != "POST" {
		t.Errorf("GET /v1/cosign: %d %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	resp, err = http.Get(w.srv.URL + "/nope")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("unknown path: %d", resp.StatusCode)
	}
}
