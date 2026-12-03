package anchor

import (
	"context"
	"fmt"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/proof"
)

// Submitter appends entries to a log and returns the signed checkpoint and a
// receipt per entry. Implementations: LocalSubmitter and Client.
type Submitter interface {
	Submit(ctx context.Context, entries []log.Entry) (*log.Result, error)
}

// LocalSubmitter submits to a log opened in this process.
type LocalSubmitter struct{ Log *log.Log }

// Submit implements Submitter.
func (s LocalSubmitter) Submit(_ context.Context, entries []log.Entry) (*log.Result, error) {
	return s.Log.Append(entries)
}

// Options configures Anchor.
type Options struct {
	// TrustedKey, if set, pins the log key: anchoring fails unless the log
	// signs with it. Strongly recommended for remote logs.
	TrustedKey *pqsig.PublicKey
	// TrustedSLHKey, if set, pins the log's SLH-DSA key: a dual-signed
	// checkpoint must verify under it.
	TrustedSLHKey *pqsig.SLHPublicKey
	// RequireBoth fails anchoring unless the log returns dual-signed
	// checkpoints and both signatures verify under pinned keys (TrustedKey
	// and TrustedSLHKey).
	RequireBoth bool
	// EmbedKey stores the log's public key in each bundle.
	EmbedKey bool
}

// Anchor submits entries (in chunks of at most log.MaxBatch) and returns one
// bundle per entry, in order. Every bundle is verified before it is returned,
// so a log or server that returns a bogus receipt is caught immediately
// rather than when the evidence is needed.
func Anchor(ctx context.Context, s Submitter, entries []log.Entry, opts Options) ([]*proof.Bundle, error) {
	bundles := make([]*proof.Bundle, 0, len(entries))
	for start := 0; start < len(entries); start += log.MaxBatch {
		chunk := entries[start:min(start+log.MaxBatch, len(entries))]
		res, err := s.Submit(ctx, chunk)
		if err != nil {
			return nil, err
		}
		if len(res.Receipts) != len(chunk) {
			return nil, fmt.Errorf("log returned %d receipts for %d entries", len(res.Receipts), len(chunk))
		}
		for i, e := range chunk {
			b, err := proof.New(e, res, i, opts.EmbedKey)
			if err != nil {
				return nil, err
			}
			// Check against the key the log just used, even if it is not
			// going to be embedded.
			check := *b
			check.LogKey.PublicKey = res.PublicKey
			if check.SLHLogKey != nil {
				slh := *check.SLHLogKey
				slh.PublicKey = res.SLHPublicKey
				check.SLHLogKey = &slh
			}
			vopts := proof.Options{TrustedKey: opts.TrustedKey, TrustedSLHKey: opts.TrustedSLHKey, RequireBoth: opts.RequireBoth}
			if _, err := proof.Verify(&check, proof.ExpectFromEntry(e), vopts); err != nil {
				return nil, fmt.Errorf("log returned an invalid proof for entry %d: %w", start+i, err)
			}
			bundles = append(bundles, b)
		}
	}
	return bundles, nil
}
