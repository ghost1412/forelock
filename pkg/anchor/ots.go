package anchor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/ots"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

// OTSDir is the conventional directory of OpenTimestamps sidecar files.
const OTSDir = "ots-anchors"

// CheckpointDigest returns the SHA-256 of the checkpoint's canonical bytes
// (docs/proof-format.md, section 4). It commits to the origin, tree size,
// root hash and timestamp. It does not cover the signature: the signature
// is a statement about those same bytes, checked separately.
func CheckpointDigest(cp log.Checkpoint) ([]byte, error) {
	msg, err := cp.Canonical()
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(msg)
	return h[:], nil
}

// OTSFileName returns "<digest hex>.ots", the sidecar name for a checkpoint.
func OTSFileName(digest []byte) string { return hex.EncodeToString(digest) + ".ots" }

// OTS is an Anchorer that timestamps the checkpoint digest with
// OpenTimestamps: it submits SHA-256(canonical checkpoint) to calendar
// servers and stores the resulting (initially pending) proof as the sidecar
// <Dir>/<digest hex>.ots. `forelock ots upgrade` completes it later.
//
// OpenTimestamps and its calendars are third-party services. Publish makes
// network requests, bounded by Stamper.Timeout, and fails only if fewer than
// Stamper.MinOK calendars accepted; wrap it in Async so a slow or
// unreachable calendar can never delay a log append.
type OTS struct {
	// Dir receives the sidecar files; it is created if missing.
	Dir string
	// Stamper holds the calendars, timeouts and minimum number of successes.
	Stamper ots.Stamper
	// LogKey, if set, makes Publish refuse a checkpoint it did not sign.
	LogKey *pqsig.PublicKey
	// OnResults, if set, receives the per-calendar outcomes of each stamping
	// attempt (not called when a sidecar already exists).
	OnResults func([]ots.CalendarResult)
}

// Name implements Anchorer.
func (o *OTS) Name() string { return "OpenTimestamps (Bitcoin, via third-party calendars)" }

// Path returns the sidecar path for a checkpoint digest.
func (o *OTS) Path(digest []byte) string { return filepath.Join(o.Dir, OTSFileName(digest)) }

// Publish implements Anchorer. A checkpoint that already has a valid
// sidecar is left alone (no network traffic, not an error).
func (o *OTS) Publish(ctx context.Context, cc witness.CosignedCheckpoint) (string, error) {
	cp := cc.Checkpoint
	if o.LogKey != nil {
		if err := cp.Verify(o.LogKey); err != nil {
			return "", fmt.Errorf("ots: refusing a checkpoint the log key did not sign: %w", err)
		}
	}
	digest, err := CheckpointDigest(cp.Checkpoint)
	if err != nil {
		return "", err
	}
	path := o.Path(digest)
	if data, err := os.ReadFile(path); err == nil {
		if f, perr := ots.Parse(data); perr == nil && f.CheckDigest(digest) == nil {
			return path + " (already stamped)", nil
		}
		return "", fmt.Errorf("ots: %s exists but is not a valid timestamp of this checkpoint; move it away", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	f, results, err := o.Stamper.Stamp(ctx, digest)
	if o.OnResults != nil && results != nil {
		o.OnResults(results)
	}
	if err != nil {
		return "", err
	}
	data, err := f.Marshal()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(o.Dir, 0o755); err != nil {
		return "", err
	}
	if err := WriteFileAtomic(path, data); err != nil {
		return "", err
	}
	ok := 0
	for _, r := range results {
		if r.Err == nil {
			ok++
		}
	}
	return fmt.Sprintf("%s (pending, accepted by %d of %d calendars)", path, ok, len(results)), nil
}

// WriteFileAtomic writes data to path through a temporary file in the same
// directory, so a reader never sees a partial file.
func WriteFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error { tmp.Close(); os.Remove(name); return err }
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// Async runs another Anchorer in the background so that a slow or failing
// medium never delays the caller (for example a log append). Publish returns
// immediately; the outcome goes to OnDone.
type Async struct {
	Inner Anchorer
	// OnDone, if set, is called from the background goroutine with the
	// inner anchorer's result.
	OnDone func(name, location string, err error)

	wg sync.WaitGroup
}

// Name implements Anchorer.
func (a *Async) Name() string { return a.Inner.Name() + " (background)" }

// Publish implements Anchorer. It never fails and never waits. The
// background work keeps running if ctx is cancelled (the inner anchorer has
// its own timeouts); call Wait before exiting.
func (a *Async) Publish(ctx context.Context, cc witness.CosignedCheckpoint) (string, error) {
	bg := context.WithoutCancel(ctx)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		loc, err := a.Inner.Publish(bg, cc)
		if a.OnDone != nil {
			a.OnDone(a.Inner.Name(), loc, err)
		}
	}()
	return "queued in the background", nil
}

// Wait blocks until all queued publications have finished.
func (a *Async) Wait() { a.wg.Wait() }
