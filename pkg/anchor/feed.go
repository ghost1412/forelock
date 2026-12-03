package anchor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

// Anchorer publishes checkpoints to an append-only public medium that the
// log operator does not control alone: once a checkpoint is there, the
// operator can no longer deny having signed it, nor show a different history
// for the same tree size.
//
// GitFeed is the one implementation shipped with Forelock. Others (for
// example OpenTimestamps, see docs/external-anchoring.md) can be added behind
// this interface without touching the log or the proof format.
type Anchorer interface {
	// Name identifies the medium in messages.
	Name() string
	// Publish records the checkpoint (and the cosignatures it carries). It
	// returns a human-readable location of the record. Publishing a
	// checkpoint that is already recorded is not an error.
	Publish(ctx context.Context, cc witness.CosignedCheckpoint) (location string, err error)
}

// Feed errors.
var (
	// ErrFeedConflict: the feed already holds a different root for this tree
	// size. For a log this is proof of equivocation.
	ErrFeedConflict = errors.New("feed holds a different root for this tree size")
	// ErrFeedRegression: the checkpoint is older than the feed's newest.
	ErrFeedRegression = errors.New("checkpoint is older than the newest one in the feed")
)

// Feed record identification.
const (
	FeedFormat  = "forelock-checkpoint-feed"
	FeedVersion = 1
	// FeedDir is the conventional directory of checkpoint feeds in a repository.
	FeedDir = "checkpoints-feed"
)

// FeedRecord is one line of a checkpoint feed file.
type FeedRecord struct {
	Format            string                `json:"format"`
	Version           int                   `json:"version"`
	LogKeyFingerprint string                `json:"log_key_fingerprint"`
	Checkpoint        log.SignedCheckpoint  `json:"checkpoint"`
	Cosignatures      []witness.Cosignature `json:"cosignatures,omitempty"`
}

// FeedFileName returns the file name for a log origin: "<escaped origin>.jsonl".
// Origins may contain "/" and ":", which are not safe in file names, so they
// are percent-escaped ("/" becomes "%2F", ":" becomes "%3A").
func FeedFileName(origin string) string {
	r := strings.NewReplacer("%", "%25", "/", "%2F", ":", "%3A")
	return r.Replace(origin) + ".jsonl"
}

// GitFeed appends signed checkpoint lines to a file in a directory that is
// tracked by git (conventionally checkpoints-feed/). It does not run git:
// committing and pushing is left to the caller, for example a GitHub Action
// that commits the file on a schedule. The git history, hosted somewhere the
// log operator cannot rewrite, is the append-only medium.
type GitFeed struct {
	// Dir is the feed directory; it is created if missing.
	Dir string
	// LogKey is the log's public key. Records whose checkpoint it did not
	// sign are refused, so the feed only ever contains genuine checkpoints.
	LogKey *pqsig.PublicKey
}

// Name implements Anchorer.
func (g *GitFeed) Name() string { return "git checkpoint feed" }

// Path returns the feed file for origin.
func (g *GitFeed) Path(origin string) string { return filepath.Join(g.Dir, FeedFileName(origin)) }

// Publish implements Anchorer.
func (g *GitFeed) Publish(_ context.Context, cc witness.CosignedCheckpoint) (string, error) {
	if g.LogKey == nil {
		return "", errors.New("feed: a log public key is required")
	}
	cp := cc.Checkpoint
	if err := cp.Verify(g.LogKey); err != nil {
		return "", fmt.Errorf("feed: refusing a checkpoint the log key did not sign: %w", err)
	}
	if err := os.MkdirAll(g.Dir, 0o755); err != nil {
		return "", err
	}
	path := g.Path(cp.Origin)
	recs, err := ReadFeed(path, g.LogKey)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("feed %s is not intact: %w", path, err)
	}
	rec := FeedRecord{
		Format: FeedFormat, Version: FeedVersion,
		LogKeyFingerprint: g.LogKey.Fingerprint(),
		Checkpoint:        cp,
		Cosignatures:      cc.Cosignatures,
	}
	if n := len(recs); n > 0 {
		last := recs[n-1].Checkpoint
		switch {
		case cp.TreeSize < last.TreeSize:
			return "", fmt.Errorf("%w: size %d, feed is at %d", ErrFeedRegression, cp.TreeSize, last.TreeSize)
		case cp.TreeSize == last.TreeSize && cp.RootHash != last.RootHash:
			return "", fmt.Errorf("%w (%d): root %s vs %s in the feed", ErrFeedConflict, cp.TreeSize, cp.RootHash, last.RootHash)
		case cp.TreeSize == last.TreeSize:
			// Same head: only worth a new line if it adds witnesses.
			have := map[string]bool{}
			for _, r := range recs {
				if r.Checkpoint.TreeSize == cp.TreeSize {
					for _, c := range r.Cosignatures {
						have[c.Witness] = true
					}
				}
			}
			var fresh []witness.Cosignature
			for _, c := range cc.Cosignatures {
				if !have[c.Witness] {
					fresh = append(fresh, c)
				}
			}
			if len(fresh) == 0 {
				return fmt.Sprintf("%s (already recorded, line %d)", path, n), nil
			}
			rec.Cosignatures = fresh
		case cp.Timestamp.Before(last.Timestamp):
			return "", fmt.Errorf("%w: timestamp is earlier than the newest record's", ErrFeedRegression)
		}
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s (line %d)", path, len(recs)+1), nil
}

// ReadFeed parses and validates a feed file: every line must be a
// well-formed record whose checkpoint is signed by logKey (if non-nil), all
// of one origin, with non-decreasing sizes and times, and one root per size.
// A missing file returns an error satisfying errors.Is(err, os.ErrNotExist).
func ReadFeed(path string, logKey *pqsig.PublicKey) ([]FeedRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var recs []FeedRecord
	r := bufio.NewReader(bytes.NewReader(data))
	for n := 1; ; n++ {
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(line) != 0 {
				return nil, fmt.Errorf("line %d is not newline-terminated", n)
			}
			return recs, nil
		}
		if err != nil {
			return nil, err
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		var rec FeedRecord
		if err := dec.Decode(&rec); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if rec.Format != FeedFormat || rec.Version != FeedVersion {
			return nil, fmt.Errorf("line %d: unsupported format %q version %d", n, rec.Format, rec.Version)
		}
		if logKey != nil {
			if rec.LogKeyFingerprint != logKey.Fingerprint() {
				return nil, fmt.Errorf("line %d: record is for key %s, not the trusted key", n, rec.LogKeyFingerprint)
			}
			if err := rec.Checkpoint.Verify(logKey); err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
		}
		if len(recs) > 0 {
			prev := recs[len(recs)-1].Checkpoint
			switch {
			case rec.Checkpoint.Origin != prev.Origin:
				return nil, fmt.Errorf("line %d: origin changed from %q to %q", n, prev.Origin, rec.Checkpoint.Origin)
			case rec.Checkpoint.TreeSize < prev.TreeSize:
				return nil, fmt.Errorf("line %d: tree size decreased from %d to %d", n, prev.TreeSize, rec.Checkpoint.TreeSize)
			case rec.Checkpoint.TreeSize == prev.TreeSize && rec.Checkpoint.RootHash != prev.RootHash:
				return nil, fmt.Errorf("line %d: two roots for tree size %d (equivocation)", n, prev.TreeSize)
			case rec.Checkpoint.Timestamp.Before(prev.Timestamp):
				return nil, fmt.Errorf("line %d: timestamp went backwards", n)
			}
		}
		recs = append(recs, rec)
	}
}
