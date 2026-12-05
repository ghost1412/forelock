package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghost1412/forelock/pkg/anchor"
	"github.com/ghost1412/forelock/pkg/log"
)

func serve(t *testing.T, opts ...Option) *httptest.Server {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "log")
	if _, err := log.Init(dir, "test-log"); err != nil {
		t.Fatal(err)
	}
	l, err := log.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	srv := httptest.NewServer(New(l, nil, opts...))
	t.Cleanup(srv.Close)
	return srv
}

func send(t *testing.T, method, url, auth, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func TestAppendNeedsToken(t *testing.T) {
	srv := serve(t, WithTokens([]string{"first", "second"}))
	// An empty request is refused after authentication, so nothing is signed.
	const body = `{"entries":[]}`
	for auth, want := range map[string]int{
		"":              http.StatusUnauthorized,
		"Bearer wrong":  http.StatusUnauthorized,
		"Bearer ":       http.StatusUnauthorized,
		"Basic first":   http.StatusUnauthorized,
		"Bearer first":  http.StatusBadRequest,
		"bearer second": http.StatusBadRequest,
	} {
		if got := send(t, "POST", srv.URL+"/v1/entries", auth, body).StatusCode; got != want {
			t.Errorf("POST with %q: status %d, want %d", auth, got, want)
		}
	}
	if got := send(t, "GET", srv.URL+"/v1/checkpoint", "", "").StatusCode; got != http.StatusOK {
		t.Errorf("GET without a token: status %d", got)
	}
}

func TestRateLimit(t *testing.T) {
	// So slow that nothing refills during the test; the burst is one.
	srv := serve(t, WithRateLimit(0.001, 0.001))
	for _, c := range []struct{ method, path string }{{"POST", "/v1/entries"}, {"GET", "/v1/checkpoint"}} {
		if got := send(t, c.method, srv.URL+c.path, "", "{}").StatusCode; got == http.StatusTooManyRequests {
			t.Fatalf("first %s was limited", c.method)
		}
		resp := send(t, c.method, srv.URL+c.path, "", "{}")
		if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
			t.Errorf("second %s: status %d, Retry-After %q", c.method, resp.StatusCode, resp.Header.Get("Retry-After"))
		}
	}
	// A forwarding header does not give a client a new bucket.
	req, _ := http.NewRequest("GET", srv.URL+"/v1/checkpoint", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("X-Forwarded-For changed the client: status %d", resp.StatusCode)
	}
}

func TestClientSendsToken(t *testing.T) {
	srv := serve(t, WithTokens([]string{"secret"}))
	entries := []log.Entry{entry("with a token")}
	if _, err := (&anchor.Client{BaseURL: srv.URL}).Submit(context.Background(), entries); err == nil {
		t.Error("submission without a token was accepted")
	}
	if _, err := (&anchor.Client{BaseURL: srv.URL, Token: "secret"}).Submit(context.Background(), entries); err != nil {
		t.Errorf("submission with the token: %v", err)
	}
}

// A batch of submissions larger than the burst waits and finishes.
func TestClientWaitsOutRateLimit(t *testing.T) {
	srv := serve(t, WithRateLimit(2, 2)) // burst of eight
	c := &anchor.Client{BaseURL: srv.URL}
	for i := 0; i < 11; i++ {
		if _, err := c.Checkpoint(context.Background()); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}
	for i := 0; i < 10; i++ {
		if _, err := c.Submit(context.Background(), []log.Entry{entry("batch")}); err != nil {
			t.Fatalf("submission %d: %v", i, err)
		}
	}
}
