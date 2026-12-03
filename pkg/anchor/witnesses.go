package anchor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/proof"
	"github.com/ghost1412/forelock/pkg/witness"
)

// ErrWitnessTimeout is returned by WaitWitnesses when the log did not
// collect enough cosignatures in time. The bundles are left unchanged.
var ErrWitnessTimeout = errors.New("timed out waiting for witness cosignatures")

// WitnessOptions configures WaitWitnesses.
type WitnessOptions struct {
	// MinWitnesses is the number of distinct witnesses that must have
	// cosigned; values below 1 are treated as 1.
	MinWitnesses int
	// Timeout bounds the wait; zero selects 30 seconds.
	Timeout time.Duration
	// Poll is the polling period; zero selects 500 ms.
	Poll time.Duration
	// TrustedKey pins the log key used to re-check bundles that have to be
	// re-based; if nil the key the server reports is used.
	TrustedKey *pqsig.PublicKey
	// TrustedSLHKey does the same for the SLH-DSA key of dual-signed
	// checkpoints.
	TrustedSLHKey *pqsig.SLHPublicKey
}

// WaitWitnesses fetches witness cosignatures from the log into bundles,
// upgrading them to proof version 2. It waits until the log reports at least
// MinWitnesses distinct cosignatures for the bundle's checkpoint.
//
// Witnesses cosign the log's newest checkpoint, so one that was superseded
// before it was cosigned may never get cosignatures. In that case the bundle
// is re-based onto the earliest later checkpoint that did: its inclusion
// proof is replaced by one relative to that checkpoint, and the result is
// verified before it replaces the old one.
//
// Cosignatures are not verified here (the client does not know the witness
// keys); `forelock verify --witness-key ... --quorum K` does that.
func WaitWitnesses(ctx context.Context, c *Client, bundles []*proof.Bundle, opts WitnessOptions) error {
	k := max(opts.MinWitnesses, 1)
	timeout, poll := opts.Timeout, opts.Poll
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var logKey *pqsig.PublicKey
	logKeyFor := func() (*pqsig.PublicKey, error) {
		if opts.TrustedKey != nil {
			return opts.TrustedKey, nil
		}
		if logKey == nil {
			r, err := c.Checkpoint(ctx)
			if err != nil {
				return nil, err
			}
			if logKey, err = pqsig.ParsePublicKey(r.PublicKey); err != nil {
				return nil, err
			}
		}
		return logKey, nil
	}

	// The log's SLH-DSA key, needed only to re-base onto a dual-signed
	// checkpoint.
	var slhKey *pqsig.SLHPublicKey
	slhKeyFor := func() (*pqsig.SLHPublicKey, error) {
		if opts.TrustedSLHKey != nil {
			return opts.TrustedSLHKey, nil
		}
		if slhKey == nil {
			r, err := c.Checkpoint(ctx)
			if err != nil {
				return nil, err
			}
			if slhKey, err = pqsig.ParseSLHPublicKey(r.SLHPublicKey); err != nil {
				return nil, fmt.Errorf("the log did not report an SLH-DSA key: %w", err)
			}
		}
		return slhKey, nil
	}

	// One poll per distinct checkpoint size; most batches share a checkpoint.
	type key struct{ size uint64 }
	groups := map[key][]*proof.Bundle{}
	for _, b := range bundles {
		kk := key{b.Checkpoint.TreeSize}
		groups[kk] = append(groups[kk], b)
	}
	for kk, group := range groups {
		cc, err := waitCosigned(ctx, c, kk.size, k, nil, poll)
		if err != nil {
			return err
		}
		for _, b := range group {
			if cc.Checkpoint.TreeSize == b.Checkpoint.TreeSize && cc.Checkpoint.RootHash == b.Checkpoint.RootHash {
				b.AttachCosignatures(cc.Cosignatures)
				continue
			}
			// Re-base onto the cosigned checkpoint.
			idx := b.LeafIndex
			rc, err := waitCosigned(ctx, c, cc.Checkpoint.TreeSize, k, &idx, poll)
			if err != nil {
				return err
			}
			if rc.Receipt == nil || rc.Receipt.Index != idx {
				return fmt.Errorf("log did not return a receipt for entry %d", idx)
			}
			pk, err := logKeyFor()
			if err != nil {
				return err
			}
			vopts := proof.Options{TrustedKey: pk}
			var slhRaw []byte
			if rc.Checkpoint.IsDual() {
				spk, err := slhKeyFor()
				if err != nil {
					return err
				}
				vopts.TrustedSLHKey, slhRaw = spk, spk.Bytes()
			}
			nb := *b
			nb.Cosignatures = nil
			nb.Rebase(rc.Checkpoint, rc.Receipt.InclusionProof, slhRaw)
			if _, err := proof.Verify(&nb, proof.ExpectFromEntry(b.Entry), vopts); err != nil {
				return fmt.Errorf("re-based proof for entry %d is invalid: %w", idx, err)
			}
			*b = nb
			b.AttachCosignatures(rc.Cosignatures)
		}
	}
	return nil
}

func waitCosigned(ctx context.Context, c *Client, minSize uint64, k int, index *uint64, poll time.Duration) (*witness.CosignedCheckpoint, error) {
	for {
		cc, err := c.Cosigned(ctx, minSize, k, index)
		if err == nil {
			return cc, nil
		}
		if !errors.Is(err, ErrNotCosignedYet) {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w (wanted %d witness(es) for a checkpoint of size >= %d)", ErrWitnessTimeout, k, minSize)
			}
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w (wanted %d witness(es) for a checkpoint of size >= %d)", ErrWitnessTimeout, k, minSize)
		case <-time.After(poll):
		}
	}
}
