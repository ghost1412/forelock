package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

// serveBody sends body to the handler and checks what must hold for any input:
// no panic, no server error, and a JSON answer.
func serveBody(t *testing.T, h http.Handler, path, body string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code >= 500 {
		t.Fatalf("POST %s with %q: status %d: %s", path, body, rec.Code, rec.Body)
	}
	if !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("POST %s: answer is not JSON: %q", path, rec.Body)
	}
}

var bodySeeds = []string{
	``, `{}`, `[]`, `null`, `{"entries":[]}`, `{"entries":[{}]}`, `{"entries":null}`,
	`{"entries":[{"type":"file","artifact":{"size":-1}}]}`,
	`{"checkpoint":{},"consistency_proof":[]}`,
	`{"checkpoint":{"checkpoint":{"origin":"x","tree_size":1,"root_hash":"zz"}}}`,
	`{"entries":[]} trailing`, "\x00\xff", strings.Repeat(`{"a":`, 200),
}

func FuzzLogEntriesBody(f *testing.F) {
	dir := filepath.Join(f.TempDir(), "log")
	if _, err := log.Init(dir, "fuzz-log"); err != nil {
		f.Fatal(err)
	}
	l, err := log.Open(dir)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { l.Close() })
	h := New(l, nil)
	for _, s := range bodySeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) { serveBody(t, h, "/v1/entries", body) })
}

func FuzzWitnessCosignBody(f *testing.F) {
	sk, err := pqsig.GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	dir := filepath.Join(f.TempDir(), "w")
	if _, err := witness.Init(dir, sk.Public(), ""); err != nil {
		f.Fatal(err)
	}
	w, err := witness.Open(dir)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { w.Close() })
	h := NewWitness(w, nil)
	for _, s := range bodySeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) { serveBody(t, h, "/v1/cosign", body) })
}
