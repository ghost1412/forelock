package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/ghost1412/forelock/pkg/anchor"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

func (c *cli) feedCmd(args []string) error {
	if len(args) == 0 {
		return usageErrorf("usage: forelock feed <append|verify> [flags]")
	}
	switch args[0] {
	case "append":
		return c.feedAppend(args[1:])
	case "verify":
		return c.feedVerify(args[1:])
	}
	return usageErrorf("unknown feed command %q (want append or verify)", args[0])
}

// feedAppend fetches the log's latest checkpoint (with any witness
// cosignatures) and appends it to the git-tracked feed file. It does not run
// git: a workflow commits the result.
func (c *cli) feedAppend(args []string) error {
	fs := c.newFlagSet("feed append")
	serverURL := fs.String("server", "", "URL of the log server (required)")
	pubkey := fs.String("pubkey", "", "the log's public key file (required): only checkpoints it signed are recorded")
	feedDir := fs.String("feed-dir", anchor.FeedDir, "feed directory")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *serverURL == "" || *pubkey == "" {
		return usageErrorf("usage: forelock feed append --server URL --pubkey log.pub [--feed-dir %s]", anchor.FeedDir)
	}
	pk, err := pqsig.ReadPublicKeyFile(*pubkey)
	if err != nil {
		return fmt.Errorf("reading --pubkey: %w", err)
	}
	client := &anchor.Client{BaseURL: *serverURL}
	latest, err := client.Checkpoint(c.ctx)
	if err != nil {
		return err
	}
	if latest.Fingerprint != pk.Fingerprint() {
		return fmt.Errorf("the server's log key is %s, not the pinned key %s", latest.Fingerprint, pk.Fingerprint())
	}
	cc := witness.CosignedCheckpoint{Checkpoint: latest.Checkpoint}
	got, err := client.Cosigned(c.ctx, latest.Checkpoint.TreeSize, 1, nil)
	switch {
	case err == nil:
		if got.Checkpoint.TreeSize == latest.Checkpoint.TreeSize && got.Checkpoint.RootHash == latest.Checkpoint.RootHash {
			cc.Cosignatures = got.Cosignatures
		}
	case errors.Is(err, anchor.ErrNotCosignedYet), errors.Is(err, anchor.ErrNoWitnesses):
	default:
		return err
	}
	feed := &anchor.GitFeed{Dir: *feedDir, LogKey: pk}
	loc, err := feed.Publish(c.ctx, cc)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Recorded checkpoint of size %d (root %s) with %d cosignature(s)\n", cc.Checkpoint.TreeSize, cc.Checkpoint.RootHash, len(cc.Cosignatures))
	fmt.Fprintf(c.out, "  %s\n", loc)
	fmt.Fprintf(c.out, "Commit and push the feed file: its git history is the public, append-only record.\n")
	return nil
}

func (c *cli) feedVerify(args []string) error {
	fs := c.newFlagSet("feed verify")
	pubkey := fs.String("pubkey", "", "the log's public key file (required)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *pubkey == "" {
		return usageErrorf("usage: forelock feed verify FILE --pubkey log.pub")
	}
	pk, err := pqsig.ReadPublicKeyFile(*pubkey)
	if err != nil {
		return fmt.Errorf("reading --pubkey: %w", err)
	}
	recs, err := anchor.ReadFeed(pos[0], pk)
	if errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err != nil {
		fmt.Fprintf(c.err, "FAILED: feed %s is NOT intact: %v\n", pos[0], err)
		return &exitError{code: 1}
	}
	if len(recs) == 0 {
		fmt.Fprintf(c.out, "OK: feed %s is empty\n", pos[0])
		return nil
	}
	last := recs[len(recs)-1].Checkpoint
	fmt.Fprintf(c.out, "OK: feed %s is intact\n", pos[0])
	fmt.Fprintf(c.out, "  records: %d, all signed by key %s, sizes and times never decrease\n", len(recs), pk.Fingerprint())
	fmt.Fprintf(c.out, "  newest:  size %d, root %s, %s\n", last.TreeSize, last.RootHash, last.Timestamp.UTC().Format("2006-01-02T15:04:05Z"))
	return nil
}
