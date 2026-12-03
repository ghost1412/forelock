package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghost1412/forelock/pkg/anchor"
	"github.com/ghost1412/forelock/pkg/hashing"
	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/proof"
)

func start(t *testing.T) (*httptest.Server, *pqsig.PublicKey) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "log")
	pk, err := log.Init(dir, "server-test")
	if err != nil {
		t.Fatal(err)
	}
	l, err := log.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(l, nil))
	t.Cleanup(func() { srv.Close(); l.Close() })
	return srv, pk
}

func entry(content string) log.Entry {
	return log.Entry{Type: log.TypeFile, Artifact: log.Artifact{
		Digests: hashing.SumBytes([]byte(content)), Size: int64(len(content))}}
}

func do(t *testing.T, method, url, body string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func submit(t *testing.T, srv *httptest.Server, es ...log.Entry) *log.Result {
	t.Helper()
	body, _ := json.Marshal(log.SubmitRequest{Entries: es})
	resp, data := do(t, http.MethodPost, srv.URL+"/v1/entries", string(body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("submit: %s %s", resp.Status, data)
	}
	var res log.Result
	if err := json.Unmarshal(data, &res); err != nil {
		t.Fatal(err)
	}
	return &res
}

func TestSubmitCheckpointProofConsistency(t *testing.T) {
	srv, pk := start(t)

	var results []*log.Result
	var entries []log.Entry
	for _, n := range []int{1, 3, 2} {
		var batch []log.Entry
		for i := 0; i < n; i++ {
			batch = append(batch, entry(strings.Repeat("e", len(entries)+len(batch))))
		}
		res := submit(t, srv, batch...)
		if len(res.Receipts) != n {
			t.Fatalf("got %d receipts", len(res.Receipts))
		}
		if res.Fingerprint != pk.Fingerprint() {
			t.Fatal("wrong key fingerprint")
		}
		results = append(results, res)
		entries = append(entries, batch...)
	}

	// Checkpoint endpoint.
	resp, data := do(t, http.MethodGet, srv.URL+"/v1/checkpoint", "")
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("checkpoint: %s %v", resp.Status, resp.Header)
	}
	var cp log.CheckpointResponse
	if err := json.Unmarshal(data, &cp); err != nil {
		t.Fatal(err)
	}
	if cp.Checkpoint.TreeSize != 6 || cp.Fingerprint != pk.Fingerprint() {
		t.Fatalf("checkpoint %+v", cp)
	}
	if err := cp.Checkpoint.Verify(pk); err != nil {
		t.Fatal(err)
	}

	// Proof endpoint, for every entry.
	for i, e := range entries {
		resp, data := do(t, http.MethodGet, srv.URL+"/v1/proof/"+itoa(i), "")
		if resp.StatusCode != 200 {
			t.Fatalf("proof %d: %s %s", i, resp.Status, data)
		}
		var res log.Result
		if err := json.Unmarshal(data, &res); err != nil {
			t.Fatal(err)
		}
		r := res.Receipts[0]
		lh, _ := e.LeafHash()
		if r.Index != uint64(i) {
			t.Fatalf("index %d", r.Index)
		}
		if err := merkle.VerifyInclusion(lh, r.Index, res.Checkpoint.TreeSize, r.InclusionProof, res.Checkpoint.RootHash); err != nil {
			t.Fatalf("proof %d: %v", i, err)
		}
		if err := res.Checkpoint.Verify(pk); err != nil {
			t.Fatal(err)
		}
	}

	// Consistency between the checkpoints returned by the first two batches
	// and the latest one.
	for _, old := range results[:2] {
		resp, data := do(t, http.MethodGet, srv.URL+"/v1/consistency?old="+itoa(int(old.Checkpoint.TreeSize))+"&new=6", "")
		if resp.StatusCode != 200 {
			t.Fatalf("consistency: %s %s", resp.Status, data)
		}
		var c log.ConsistencyResponse
		if err := json.Unmarshal(data, &c); err != nil {
			t.Fatal(err)
		}
		if err := merkle.VerifyConsistency(c.Old, c.New, old.Checkpoint.RootHash, cp.Checkpoint.RootHash, c.Proof); err != nil {
			t.Fatalf("consistency %d..6: %v", c.Old, err)
		}
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestErrorsAreJSON(t *testing.T) {
	srv, _ := start(t)
	good, _ := json.Marshal(log.SubmitRequest{Entries: []log.Entry{entry("x")}})
	badDigest := entry("x")
	badDigest.Digests.SHA256 = "abc"
	badBody, _ := json.Marshal(log.SubmitRequest{Entries: []log.Entry{badDigest}})
	tooMany, _ := json.Marshal(log.SubmitRequest{Entries: make([]log.Entry, log.MaxBatch+1)})

	tests := []struct {
		name, method, path, body string
		status                   int
	}{
		{"not json", "POST", "/v1/entries", "nope", 400},
		{"empty body", "POST", "/v1/entries", "", 400},
		{"unknown field", "POST", "/v1/entries", `{"entries":[],"x":1}`, 400},
		{"trailing data", "POST", "/v1/entries", string(good) + `{}`, 400},
		{"no entries", "POST", "/v1/entries", `{"entries":[]}`, 400},
		{"invalid entry", "POST", "/v1/entries", string(badBody), 400},
		{"too many entries", "POST", "/v1/entries", string(tooMany), 400},
		{"oversized body", "POST", "/v1/entries", `{"entries":[{"type":"file","label":"` + strings.Repeat("a", MaxBodyBytes) + `"}]}`, 413},
		{"GET on entries", "GET", "/v1/entries", "", 405},
		{"POST on checkpoint", "POST", "/v1/checkpoint", "{}", 405},
		{"POST on proof", "POST", "/v1/proof/0", "", 405},
		{"proof out of range", "GET", "/v1/proof/5", "", 404},
		{"proof not a number", "GET", "/v1/proof/abc", "", 400},
		{"proof negative", "GET", "/v1/proof/-1", "", 400},
		{"consistency missing params", "GET", "/v1/consistency", "", 400},
		{"consistency old zero", "GET", "/v1/consistency?old=0&new=0", "", 400},
		{"consistency old>new", "GET", "/v1/consistency?old=2&new=1", "", 400},
		{"consistency beyond tree", "GET", "/v1/consistency?old=1&new=99", "", 400},
		{"unknown path", "GET", "/v1/nope", "", 404},
		{"root", "GET", "/", "", 404},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, data := do(t, tc.method, srv.URL+tc.path, tc.body)
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d, want %d (%s)", resp.StatusCode, tc.status, data)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
				t.Fatalf("content type %q", ct)
			}
			var e struct{ Error string }
			if err := json.Unmarshal(data, &e); err != nil || e.Error == "" {
				t.Fatalf("body is not a JSON error: %q", data)
			}
		})
	}
	if resp, _ := do(t, "GET", srv.URL+"/v1/entries", ""); resp.Header.Get("Allow") != "POST" {
		t.Error("missing Allow header on 405")
	}
	// None of the rejected requests may have changed the log.
	_, data := do(t, "GET", srv.URL+"/v1/checkpoint", "")
	var cp log.CheckpointResponse
	json.Unmarshal(data, &cp)
	if cp.Checkpoint.TreeSize != 0 {
		t.Fatalf("rejected requests modified the log: tree size %d", cp.Checkpoint.TreeSize)
	}
}

// TestRemoteAnchoring drives the real client against the real server and
// verifies the resulting bundles as a third party would.
func TestRemoteAnchoring(t *testing.T) {
	srv, pk := start(t)
	c := &anchor.Client{BaseURL: srv.URL + "/"}
	entries := []log.Entry{entry("one"), entry("two"), entry("three")}
	bundles, err := anchor.Anchor(context.Background(), c, entries, anchor.Options{TrustedKey: pk, EmbedKey: true})
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range bundles {
		data, _ := b.Marshal()
		parsed, err := proof.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proof.Verify(parsed, proof.ExpectFromEntry(entries[i]), proof.Options{TrustedKey: pk}); err != nil {
			t.Fatal(err)
		}
	}

	// A client pinned to a different key must refuse the server's receipts.
	other, _ := pqsig.GenerateKey()
	if _, err := anchor.Anchor(context.Background(), c, entries[:1], anchor.Options{TrustedKey: other.Public()}); err == nil {
		t.Fatal("receipts signed by an unexpected key were accepted")
	}

	// Server-side validation errors surface through the client.
	bad := entry("x")
	bad.Digests.SHA3256 = ""
	if _, err := c.Submit(context.Background(), []log.Entry{bad}); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected a 400 error, got %v", err)
	}
	if _, err := (&anchor.Client{BaseURL: "http://127.0.0.1:1"}).Submit(context.Background(), entries); err == nil {
		t.Fatal("expected a connection error")
	}
}

func TestBodyLimitDoesNotReadForever(t *testing.T) {
	srv, _ := start(t)
	resp, err := http.Post(srv.URL+"/v1/entries", "application/json", io.LimitReader(zeros{}, 3*MaxBodyBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

func startDual(t *testing.T) (*httptest.Server, *pqsig.PublicKey, *pqsig.SLHPublicKey) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "log")
	pk, slh, err := log.InitDual(dir, "server-dual-test")
	if err != nil {
		t.Fatal(err)
	}
	l, err := log.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(l, nil))
	t.Cleanup(func() { srv.Close(); l.Close() })
	return srv, pk, slh
}

// TestDualLogOverHTTP runs a dual-signing log behind the real handler: the
// wire format carries the second key and signature, a client builds version 3
// proofs that verify with both keys pinned, and the single-key wire format is
// unchanged.
func TestDualLogOverHTTP(t *testing.T) {
	srv, pk, slh := startDual(t)

	// GET /v1/checkpoint carries the SLH-DSA key and a dual-signed checkpoint.
	resp, body := do(t, "GET", srv.URL+"/v1/checkpoint", "")
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["slh_key_fingerprint"] != slh.Fingerprint() {
		t.Errorf("slh_key_fingerprint %v, want %s", raw["slh_key_fingerprint"], slh.Fingerprint())
	}
	cpRaw := raw["checkpoint"].(map[string]any)
	for _, k := range []string{"signature", "slh_signature", "key_binding"} {
		if _, ok := cpRaw[k]; !ok {
			t.Errorf("checkpoint JSON has no %q", k)
		}
	}
	var cr log.CheckpointResponse
	if err := json.Unmarshal(body, &cr); err != nil {
		t.Fatal(err)
	}
	if err := cr.Checkpoint.Verify(pk); err != nil {
		t.Fatal(err)
	}
	if err := cr.Checkpoint.VerifySLH(slh); err != nil {
		t.Fatal(err)
	}

	// Anchoring through the client builds version 3 proofs.
	c := &anchor.Client{BaseURL: srv.URL}
	entries := []log.Entry{entry("one"), entry("two")}
	bundles, err := anchor.Anchor(context.Background(), c, entries,
		anchor.Options{TrustedKey: pk, TrustedSLHKey: slh, RequireBoth: true, EmbedKey: true})
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range bundles {
		if b.Version != proof.Version3 {
			t.Fatalf("bundle %d has version %d", i, b.Version)
		}
		data, _ := b.Marshal()
		parsed, err := proof.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		res, err := proof.Verify(parsed, proof.ExpectFromEntry(entries[i]),
			proof.Options{TrustedKey: pk, TrustedSLHKey: slh, RequireBoth: true})
		if err != nil {
			t.Fatal(err)
		}
		if !res.SLHVerified || !res.SLHKeyTrusted {
			t.Errorf("result %+v", res)
		}
	}

	// GET /v1/proof/{index} is dual-signed too, and matches the receipt.
	_, pbody := do(t, "GET", srv.URL+"/v1/proof/1", "")
	var pr log.Result
	if err := json.Unmarshal(pbody, &pr); err != nil {
		t.Fatal(err)
	}
	if !pr.Checkpoint.IsDual() || pr.SLHFingerprint != slh.Fingerprint() {
		t.Error("proof endpoint is not dual")
	}

	// A client pinned to another SLH-DSA key refuses the server's receipts (the
	// check anchor.Anchor makes on every receipt, applied to one we already
	// have, so as not to make the server sign another checkpoint).
	otherSLH, _ := pqsig.GenerateSLHKey()
	if _, err := proof.Verify(bundles[0], proof.ExpectFromEntry(entries[0]),
		proof.Options{TrustedKey: pk, TrustedSLHKey: otherSLH.Public()}); !errors.Is(err, proof.ErrSLHKeyMismatch) {
		t.Fatalf("receipts under an unexpected SLH-DSA key were accepted: %v", err)
	}
	// A client that pins both keys against a single-key log refuses it.
	single, spk := start(t)
	sc := &anchor.Client{BaseURL: single.URL}
	if _, err := anchor.Anchor(context.Background(), sc, entries[:1],
		anchor.Options{TrustedKey: spk, TrustedSLHKey: slh, RequireBoth: true}); !errors.Is(err, proof.ErrNotDualSigned) {
		t.Fatalf("single-key log with RequireBoth: %v", err)
	}
	// Without RequireBoth a single-key log keeps working exactly as before,
	// and its wire format has no SLH-DSA fields.
	if _, err := anchor.Anchor(context.Background(), sc, entries[:1], anchor.Options{TrustedKey: spk}); err != nil {
		t.Fatal(err)
	}
	_, sbody := do(t, "GET", single.URL+"/v1/checkpoint", "")
	var sraw map[string]any
	if err := json.Unmarshal(sbody, &sraw); err != nil {
		t.Fatal(err)
	}
	if len(sraw) != 3 { // key_fingerprint, public_key, checkpoint: nothing new
		t.Errorf("single-key checkpoint response has fields %v", sraw)
	}
	if cp := sraw["checkpoint"].(map[string]any); len(cp) != 5 {
		t.Errorf("single-key checkpoint has fields %v", cp)
	}
}
