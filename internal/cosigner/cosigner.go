// Package cosigner is the log side of witnessing: it asks witnesses to
// cosign the log's checkpoints, verifies and durably stores the
// cosignatures it gets back, and serves them to clients.
//
// Witnesses are best effort by design. A witness that is down, slow or
// refusing never blocks appending to the log: its failures are retried with
// backoff and reported through Status (and GET /v1/witnesses).
package cosigner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

// FileCosignatures stores cosignatures next to the log's checkpoints: one
// JSON line per cosignature, append-only.
const FileCosignatures = "cosignatures.jsonl"

// DefaultInterval is how often a witness is retried by default.
const DefaultInterval = 5 * time.Second

const maxBackoffFactor = 16

type storedLine struct {
	Checkpoint  log.SignedCheckpoint `json:"checkpoint"`
	Cosignature witness.Cosignature  `json:"cosignature"`
}

// TargetStatus reports the state of one configured witness.
type TargetStatus struct {
	URL string `json:"url"`
	// Fingerprint is the witness key as reported by the witness itself.
	Fingerprint string `json:"key_fingerprint,omitempty"`
	// CosignedSize is the tree size of the latest checkpoint this witness
	// cosigned for the log.
	CosignedSize uint64     `json:"cosigned_size"`
	LastSuccess  *time.Time `json:"last_success,omitempty"`
	// LastError is empty when the last attempt succeeded.
	LastError           string `json:"last_error,omitempty"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
}

type target struct {
	url    string
	client *witness.Client
	wake   chan struct{}

	mu       sync.Mutex
	status   TargetStatus
	pk       *pqsig.PublicKey
	haveHead bool
	headSize uint64
	headRoot merkle.Hash
}

// Options configures a Cosigner.
type Options struct {
	// Interval is the retry/poll period; zero selects DefaultInterval.
	Interval time.Duration
	Logger   *slog.Logger
	// Tokens maps a witness URL to the bearer token it needs for cosigning.
	Tokens map[string]string
}

// Cosigner collects cosignatures for one log.
type Cosigner struct {
	log      *log.Log
	interval time.Duration
	logger   *slog.Logger
	targets  []*target

	mu    sync.Mutex
	file  *os.File
	size  int64
	sizes []uint64 // sorted sizes that have at least one cosignature
	by    map[uint64]*entry
}

type entry struct {
	checkpoint log.SignedCheckpoint
	cosigs     []witness.Cosignature
}

// New opens (creating it if needed) the cosignature store in dir and prepares
// to talk to the witnesses at urls.
func New(l *log.Log, dir string, urls []string, opts Options) (*Cosigner, error) {
	c := &Cosigner{log: l, interval: opts.Interval, logger: opts.Logger, by: map[uint64]*entry{}}
	if c.interval <= 0 {
		c.interval = DefaultInterval
	}
	if c.logger == nil {
		c.logger = slog.Default()
	}
	seen := map[string]bool{}
	for _, u := range urls {
		if u == "" || seen[u] {
			return nil, fmt.Errorf("empty or duplicate witness URL %q", u)
		}
		seen[u] = true
		c.targets = append(c.targets, &target{
			url:    u,
			client: &witness.Client{BaseURL: u, Token: opts.Tokens[u]},
			wake:   make(chan struct{}, 1),
			status: TargetStatus{URL: u},
		})
	}
	path := filepath.Join(dir, FileCosignatures)
	if err := c.load(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	c.file = f
	return c, nil
}

func (c *Cosigner) load(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Discard a torn trailing line left by a crash: it was never acknowledged.
	if i := bytes.LastIndexByte(data, '\n'); i != len(data)-1 {
		data = data[:i+1]
		if err := os.Truncate(path, int64(len(data))); err != nil {
			return err
		}
	}
	r := bufio.NewReader(bytes.NewReader(data))
	for n := 1; ; n++ {
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		var sl storedLine
		if err := json.Unmarshal(line, &sl); err != nil {
			return fmt.Errorf("%s line %d: %w", FileCosignatures, n, err)
		}
		if err := c.index(sl.Checkpoint, sl.Cosignature); err != nil {
			return fmt.Errorf("%s line %d: %w", FileCosignatures, n, err)
		}
	}
	c.size = int64(len(data))
	return nil
}

// index adds a cosignature to the in-memory index (caller serialises).
func (c *Cosigner) index(cp log.SignedCheckpoint, cs witness.Cosignature) error {
	e, ok := c.by[cp.TreeSize]
	if !ok {
		e = &entry{checkpoint: cp}
		c.by[cp.TreeSize] = e
		c.sizes = append(c.sizes, cp.TreeSize)
		sort.Slice(c.sizes, func(i, j int) bool { return c.sizes[i] < c.sizes[j] })
	}
	if e.checkpoint.RootHash != cp.RootHash {
		return fmt.Errorf("two different roots stored for tree size %d", cp.TreeSize)
	}
	for _, have := range e.cosigs {
		if have.Witness == cs.Witness {
			return nil // one cosignature per witness per checkpoint
		}
	}
	e.cosigs = append(e.cosigs, cs)
	return nil
}

// add stores a verified cosignature durably.
func (c *Cosigner) add(cp log.SignedCheckpoint, cs witness.Cosignature) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.by[cp.TreeSize]; ok {
		for _, have := range e.cosigs {
			if have.Witness == cs.Witness {
				return nil
			}
		}
	}
	line, err := json.Marshal(storedLine{Checkpoint: cp, Cosignature: cs})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err = c.file.Write(line); err == nil {
		err = c.file.Sync()
	}
	if err != nil {
		_ = c.file.Truncate(c.size)
		return err
	}
	c.size += int64(len(line))
	return c.index(cp, cs)
}

// Close releases the store.
func (c *Cosigner) Close() error { return c.file.Close() }

// Find returns the cosigned checkpoint with the smallest tree size that is
// at least minSize and has at least minCosigs cosignatures.
func (c *Cosigner) Find(minSize uint64, minCosigs int) (*witness.CosignedCheckpoint, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := sort.Search(len(c.sizes), func(i int) bool { return c.sizes[i] >= minSize })
	for ; i < len(c.sizes); i++ {
		e := c.by[c.sizes[i]]
		if len(e.cosigs) >= minCosigs && len(e.cosigs) > 0 {
			return &witness.CosignedCheckpoint{
				Checkpoint:   e.checkpoint,
				Cosignatures: append([]witness.Cosignature(nil), e.cosigs...),
			}, true
		}
	}
	return nil, false
}

// Status returns the state of every configured witness.
func (c *Cosigner) Status() []TargetStatus {
	out := make([]TargetStatus, 0, len(c.targets))
	for _, t := range c.targets {
		t.mu.Lock()
		out = append(out, t.status)
		t.mu.Unlock()
	}
	return out
}

// Notify tells the cosigner that the log has a new checkpoint.
func (c *Cosigner) Notify() {
	for _, t := range c.targets {
		select {
		case t.wake <- struct{}{}:
		default:
		}
	}
}

// Run serves every witness until ctx is done.
func (c *Cosigner) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, t := range c.targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.loop(ctx, t)
		}()
	}
	wg.Wait()
}

func (c *Cosigner) loop(ctx context.Context, t *target) {
	for {
		err := c.pass(ctx, t)
		t.mu.Lock()
		wait := c.interval
		if err != nil {
			t.status.ConsecutiveFailures++
			failed := t.status.ConsecutiveFailures
			if msg := err.Error(); msg != t.status.LastError {
				c.logger.Warn("witness cosigning failed", "witness", t.url, "err", msg)
			}
			t.status.LastError = err.Error()
			wait = c.interval * time.Duration(min(1<<min(failed-1, 4), maxBackoffFactor))
		} else {
			t.status.ConsecutiveFailures = 0
			t.status.LastError = ""
			now := time.Now().UTC()
			t.status.LastSuccess = &now
		}
		t.mu.Unlock()

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-t.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// pass brings one witness up to date with the log's latest checkpoint.
func (c *Cosigner) pass(ctx context.Context, t *target) error {
	cp := c.log.Checkpoint()
	t.mu.Lock()
	upToDate := t.haveHead && t.headSize == cp.TreeSize && t.headRoot == cp.RootHash
	t.mu.Unlock()
	if upToDate {
		return nil
	}

	st, err := t.client.State(ctx)
	if err != nil {
		return err
	}
	pk, err := pqsig.ParsePublicKey(st.Witness.PublicKey)
	if err != nil {
		return fmt.Errorf("witness reported an unusable public key: %w", err)
	}
	if pk.Fingerprint() != st.Witness.Fingerprint {
		return errors.New("witness public key does not match its stated fingerprint")
	}
	t.mu.Lock()
	if t.pk != nil && t.pk.Fingerprint() != pk.Fingerprint() {
		t.mu.Unlock()
		return fmt.Errorf("witness key changed from %s to %s", t.pk.Fingerprint(), pk.Fingerprint())
	}
	t.pk = pk
	t.status.Fingerprint = pk.Fingerprint()
	t.mu.Unlock()

	if st.LogKeyFingerprint != c.log.KeyInfo().Fingerprint {
		return fmt.Errorf("witness follows log key %s, this log uses %s", st.LogKeyFingerprint, c.log.KeyInfo().Fingerprint)
	}

	var have uint64
	if st.State != nil {
		have = st.State.Checkpoint.TreeSize
		switch {
		case have > cp.TreeSize:
			return fmt.Errorf("witness has cosigned a tree of size %d but this log's latest checkpoint is size %d: rollback or split view", have, cp.TreeSize)
		case have == cp.TreeSize:
			if st.State.Checkpoint.RootHash != cp.RootHash {
				return fmt.Errorf("witness holds a different root for tree size %d: split view", have)
			}
			// Already cosigned (for instance before a restart of the log).
			return c.accept(t, cp, st.State.Cosignature)
		}
	}

	req := witness.CosignRequest{Checkpoint: cp, ConsistencyProof: []merkle.Hash{}}
	if have > 0 {
		if req.ConsistencyProof, err = c.log.Consistency(have, cp.TreeSize); err != nil {
			return err
		}
	}
	cos, err := t.client.Cosign(ctx, req)
	if err != nil {
		return err
	}
	return c.accept(t, cp, *cos)
}

// accept verifies a cosignature against the witness key and stores it.
func (c *Cosigner) accept(t *target, cp log.SignedCheckpoint, cos witness.Cosignature) error {
	t.mu.Lock()
	pk := t.pk
	t.mu.Unlock()
	if err := cos.Verify(cp.Checkpoint, pk); err != nil {
		return fmt.Errorf("witness returned an invalid cosignature: %w", err)
	}
	if err := c.add(cp, cos); err != nil {
		return fmt.Errorf("storing cosignature: %w", err)
	}
	t.mu.Lock()
	t.haveHead, t.headSize, t.headRoot = true, cp.TreeSize, cp.RootHash
	t.status.CosignedSize = cp.TreeSize
	t.mu.Unlock()
	return nil
}
