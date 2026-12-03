package ots

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

// DefaultCalendars are the public aggregator endpoints the reference client
// submits to. They are run by third parties and may change or disappear;
// override them with the --calendar flag.
var DefaultCalendars = []string{
	"https://a.pool.opentimestamps.org",
	"https://b.pool.opentimestamps.org",
	"https://a.pool.eternitywall.com",
	"https://ots.btc.catallaxy.com",
}

// DefaultCalendarPatterns lists the host patterns of calendars whose pending
// attestations Upgrade will contact by default (the reference client's
// whitelist). A pending attestation is untrusted input from a file; without
// a whitelist, a crafted .ots file could make `upgrade` send requests to any
// address.
var DefaultCalendarPatterns = []string{
	"https://*.calendar.opentimestamps.org",
	"https://*.calendar.eternitywall.com",
	"https://*.calendar.catallaxy.com",
}

// DefaultTimeout is the per-request timeout when none is configured.
const DefaultTimeout = 10 * time.Second

// ErrNotReady: the calendar knows the commitment but has not yet obtained a
// Bitcoin confirmation for it (HTTP 404).
var ErrNotReady = errors.New("calendar does not have a completed timestamp for this commitment yet")

// Calendar is a client for one calendar server.
type Calendar struct {
	URL       string
	HTTP      *http.Client // nil: a client with DefaultTimeout
	UserAgent string
}

func (c *Calendar) client() *http.Client {
	var cl http.Client
	if c.HTTP != nil {
		cl = *c.HTTP
	} else {
		cl.Timeout = DefaultTimeout
	}
	// Like the reference client: follow redirects only to https on the same host.
	orig := cl.CheckRedirect
	cl.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.Hostname() != via[0].URL.Hostname() {
			return errors.New("refusing a redirect to another host or to plain http")
		}
		if orig != nil {
			return orig(req, via)
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}
	return &cl
}

func (c *Calendar) base() (string, error) {
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("calendar URL %q must be an http(s) URL without query or fragment", c.URL)
	}
	return strings.TrimRight(c.URL, "/"), nil
}

func (c *Calendar) do(ctx context.Context, method, u string, body []byte) ([]byte, int, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/vnd.opentimestamps.v1")
	ua := c.UserAgent
	if ua == "" {
		ua = "forelock-ots"
	}
	req.Header.Set("User-Agent", ua)
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponse+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(data) > MaxResponse {
		return nil, resp.StatusCode, errors.New("calendar response exceeded the size limit")
	}
	return data, resp.StatusCode, nil
}

// sanitise makes a server-supplied message safe to print: only a small
// character set survives, and only the first 160 bytes (as the reference
// client does).
func sanitise(b []byte) string {
	if len(b) > 160 {
		b = b[:160]
	}
	out := make([]byte, len(b))
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			out[i] = c
		case strings.IndexByte("#-.,; ", c) >= 0:
			out[i] = c
		default:
			out[i] = '_'
		}
	}
	return string(out)
}

// validateReply parses a calendar's tree and checks that it evaluates from
// commitment without problems and carries at least one attestation.
func validateReply(data []byte, commitment []byte) (*Timestamp, error) {
	ts, err := ParseTimestamp(data)
	if err != nil {
		return nil, err
	}
	leaves, problems := ts.Leaves(commitment)
	if len(problems) > 0 {
		return nil, fmt.Errorf("calendar returned a tree that cannot be evaluated: %w", problems[0])
	}
	if len(leaves) == 0 {
		return nil, errors.New("calendar returned a timestamp without attestations")
	}
	return ts, nil
}

// Submit sends a digest to POST <url>/digest and returns the calendar's
// tree, which starts from digest and ends in a pending attestation.
func (c *Calendar) Submit(ctx context.Context, digest []byte) (*Timestamp, error) {
	base, err := c.base()
	if err != nil {
		return nil, err
	}
	data, status, err := c.do(ctx, http.MethodPost, base+"/digest", digest)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("calendar answered HTTP %d: %s", status, sanitise(data))
	}
	return validateReply(data, digest)
}

// Get asks GET <url>/timestamp/<commitment> for the completed timestamp of a
// commitment. ErrNotReady means "ask again later".
func (c *Calendar) Get(ctx context.Context, commitment []byte) (*Timestamp, error) {
	base, err := c.base()
	if err != nil {
		return nil, err
	}
	data, status, err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s/timestamp/%x", base, commitment), nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
		return validateReply(data, commitment)
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w (%s)", ErrNotReady, sanitise(data))
	}
	return nil, fmt.Errorf("calendar answered HTTP %d: %s", status, sanitise(data))
}

// CalendarResult is the outcome of one calendar request.
type CalendarResult struct {
	URL string
	Err error
}

// Stamper creates timestamps by submitting to calendar servers.
type Stamper struct {
	// Calendars to submit to; empty means DefaultCalendars.
	Calendars []string
	// Timeout bounds each calendar request (default DefaultTimeout). All
	// calendars are contacted concurrently, so the whole call is bounded by it.
	Timeout time.Duration
	// MinOK is how many calendars must accept the digest (default 1).
	MinOK int
	// HTTP overrides the HTTP client.
	HTTP *http.Client
	// Rand supplies the nonce (default crypto/rand).
	Rand io.Reader
	// UserAgent overrides the User-Agent header.
	UserAgent string
}

// Stamp builds a pending timestamp for digest. Like the reference client it
// does not send the digest itself: it sends SHA-256(digest || nonce) with a
// fresh 16-byte random nonce kept in the file, so a calendar learns nothing
// about the data and different stamps of the same digest are unlinkable by
// the calendar. It succeeds if at least MinOK calendars accepted; the
// per-calendar outcomes are always returned.
func (s *Stamper) Stamp(ctx context.Context, digest []byte) (*File, []CalendarResult, error) {
	f, err := NewFile(digest)
	if err != nil {
		return nil, nil, err
	}
	cals := s.Calendars
	if len(cals) == 0 {
		cals = DefaultCalendars
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	minOK := s.MinOK
	if minOK <= 0 {
		minOK = 1
	}
	if minOK > len(cals) {
		return nil, nil, fmt.Errorf("ots: %d calendars required but only %d configured", minOK, len(cals))
	}
	rnd := s.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(rnd, nonce); err != nil {
		return nil, nil, fmt.Errorf("ots: reading randomness: %w", err)
	}
	commit := sha256.Sum256(append(bytes.Clone(digest), nonce...))
	tip := f.Timestamp.Then(OpAppend, nonce).Then(OpSHA256, nil)

	results := make([]CalendarResult, len(cals))
	replies := make([]*Timestamp, len(cals))
	var wg sync.WaitGroup
	for i, u := range cals {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			c := &Calendar{URL: u, HTTP: s.HTTP, UserAgent: s.UserAgent}
			ts, err := c.Submit(cctx, commit[:])
			results[i] = CalendarResult{URL: u, Err: err}
			replies[i] = ts
		}()
	}
	wg.Wait()
	ok := 0
	var errs []error
	for i, ts := range replies {
		if ts == nil {
			errs = append(errs, fmt.Errorf("%s: %w", results[i].URL, results[i].Err))
			continue
		}
		tip.Merge(ts)
		ok++
	}
	if ok < minOK {
		return nil, results, fmt.Errorf("ots: only %d of %d required calendars accepted the digest: %w", ok, minOK, errors.Join(errs...))
	}
	f.Timestamp.Sort()
	return f, results, nil
}

// UpgradeStatus is the outcome for one pending attestation.
type UpgradeStatus int

// Upgrade statuses.
const (
	// StatusUpgraded: the calendar returned a completed timestamp that now
	// replaces the pending attestation.
	StatusUpgraded UpgradeStatus = iota
	// StatusPending: the calendar does not have it yet.
	StatusPending
	// StatusPartial: the calendar returned more pending attestations only;
	// they were merged and the original was kept.
	StatusPartial
	// StatusSkipped: the calendar is not in the allowed list; it was not contacted.
	StatusSkipped
	// StatusError: the calendar could not be reached or answered badly.
	StatusError
)

func (s UpgradeStatus) String() string {
	return [...]string{"upgraded", "still pending", "partially upgraded", "skipped", "error"}[s]
}

// UpgradeItem describes one pending attestation.
type UpgradeItem struct {
	URI    string
	Status UpgradeStatus
	Detail string
}

// Upgrader completes pending attestations.
type Upgrader struct {
	// Allow lists URL patterns (see DefaultCalendarPatterns) of calendars that
	// may be contacted; empty means DefaultCalendarPatterns. Exact URLs may
	// be listed too. Pending attestations naming any other host are skipped.
	Allow   []string
	Timeout time.Duration
	HTTP    *http.Client
	// UserAgent overrides the User-Agent header.
	UserAgent string
}

// allowed matches uri against patterns: scheme, host (path.Match globbing
// with '*') and path must match, with no query or fragment.
func allowed(patterns []string, uri string) bool {
	u, err := url.Parse(uri)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return false
	}
	for _, p := range patterns {
		pu, err := url.Parse(p)
		if err != nil || pu.Host == "" {
			continue
		}
		if u.Scheme != pu.Scheme || strings.TrimRight(u.Path, "/") != strings.TrimRight(pu.Path, "/") || u.Port() != pu.Port() {
			continue
		}
		if ok, _ := path.Match(pu.Hostname(), u.Hostname()); ok {
			return true
		}
	}
	return false
}

type pendingRef struct {
	node *Timestamp
	msg  []byte
	att  Attestation
}

func collectPending(t *Timestamp, msg []byte, out *[]pendingRef) {
	for _, a := range t.Attestations {
		if a.Kind() == KindPending {
			*out = append(*out, pendingRef{t, msg, a})
		}
	}
	for _, s := range t.Steps {
		next, err := apply(s.Op, s.Arg, msg)
		if err != nil {
			continue
		}
		collectPending(s.Next, next, out)
	}
}

func hasBitcoin(t *Timestamp) bool {
	for _, a := range t.Attestations {
		if a.Kind() == KindBitcoin {
			return true
		}
	}
	for _, s := range t.Steps {
		if hasBitcoin(s.Next) {
			return true
		}
	}
	return false
}

func removeAttestation(t *Timestamp, a Attestation) {
	kept := t.Attestations[:0]
	for _, have := range t.Attestations {
		if !have.equal(a) {
			kept = append(kept, have)
		}
	}
	t.Attestations = kept
}

// Upgrade asks each allowed calendar named by a pending attestation for the
// completed timestamp. Where it gets one with a Bitcoin attestation, the
// completed tree is merged into f and that pending attestation is removed.
// f is modified only in that case; changed reports whether it was. Nothing
// returned by a calendar is trusted: a tree that does not evaluate from the
// commitment is rejected, and a Bitcoin attestation it adds is still only
// "claimed" until a block header confirms it.
func (u *Upgrader) Upgrade(ctx context.Context, f *File) (items []UpgradeItem, changed bool, err error) {
	if f.HashOp != OpSHA256 {
		return nil, false, fmt.Errorf("ots: file uses %s, not sha256", f.HashOp)
	}
	allow := u.Allow
	if len(allow) == 0 {
		allow = DefaultCalendarPatterns
	}
	timeout := u.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	var refs []pendingRef
	collectPending(f.Timestamp, f.Digest, &refs)

	type outcome struct {
		item UpgradeItem
		ts   *Timestamp
	}
	outs := make([]outcome, len(refs))
	var wg sync.WaitGroup
	for i, r := range refs {
		uri := r.att.URI()
		outs[i].item.URI = uri
		if !allowed(allow, uri) {
			outs[i].item.Status = StatusSkipped
			outs[i].item.Detail = "calendar is not in the allowed list (add it with --calendar to trust it)"
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			c := &Calendar{URL: uri, HTTP: u.HTTP, UserAgent: u.UserAgent}
			ts, err := c.Get(cctx, r.msg)
			switch {
			case errors.Is(err, ErrNotReady):
				outs[i].item.Status, outs[i].item.Detail = StatusPending, err.Error()
			case err != nil:
				outs[i].item.Status, outs[i].item.Detail = StatusError, err.Error()
			default:
				outs[i].ts = ts
			}
		}()
	}
	wg.Wait()

	for i, r := range refs {
		o := &outs[i]
		if o.ts == nil {
			items = append(items, o.item)
			continue
		}
		r.node.Merge(o.ts)
		if hasBitcoin(o.ts) {
			removeAttestation(r.node, r.att)
			o.item.Status = StatusUpgraded
		} else {
			o.item.Status = StatusPartial
			o.item.Detail = "the calendar returned only further pending attestations"
		}
		changed = true
		items = append(items, o.item)
	}
	if changed {
		f.Timestamp.Sort()
	}
	return items, changed, nil
}
