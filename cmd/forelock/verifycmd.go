package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/ghost1412/forelock/pkg/anchor"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/proof"
)

func (c *cli) verifyCmd(args []string) error {
	fs := c.newFlagSet("verify")
	pubkey := fs.String("pubkey", "", "the log's public key file, obtained from the log operator out of band")
	sig := fs.String("sig", "", "detached signature file (use with --data)")
	data := fs.String("data", "", "data file the detached signature covers")
	rev := fs.String("git", "", "verify a proof for this git commit (revision)")
	repo := fs.String("repo", ".", "git repository for --git")
	var witnessKeys multiFlag
	fs.Var(&witnessKeys, "witness-key", "trusted witness public key file (repeatable); use with --quorum")
	quorum := fs.Int("quorum", 0, "require at least K distinct trusted witnesses to have cosigned the checkpoint")
	otsPath := fs.String("ots", "", "also check that this OpenTimestamps .ots file stamps the proof's checkpoint")
	var otsRoots, otsHeaders multiFlag
	fs.Var(&otsRoots, "bitcoin-merkle-root", "with --ots: merkle root of the Bitcoin block (64 hex), optionally HEIGHT:HEX; repeatable")
	fs.Var(&otsHeaders, "block-header-file", "with --ots: file with a Bitcoin block header from your own node; repeatable")
	otsExplorer := fs.String("explorer", "", "with --ots: Esplora-compatible block explorer API URL (adds trust in that service)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if *otsPath == "" && (len(otsRoots) > 0 || len(otsHeaders) > 0 || *otsExplorer != "") {
		return usageErrorf("--bitcoin-merkle-root, --block-header-file and --explorer need --ots FILE")
	}
	if *quorum < 0 {
		return usageErrorf("--quorum must not be negative")
	}
	if (len(witnessKeys) > 0) != (*quorum > 0) {
		return usageErrorf("--witness-key and --quorum go together: give the trusted witness keys and how many of them must have cosigned (e.g. --witness-key w1.pub --witness-key w2.pub --quorum 2)")
	}

	var (
		want      proof.Expect
		proofPath string
		subject   string
	)
	switch {
	case *rev != "":
		if len(pos) != 1 || *sig != "" || *data != "" {
			return usageErrorf("usage: forelock verify --git REV [--repo PATH] PROOF")
		}
		e, err := anchor.GitCommitEntry(c.ctx, *repo, *rev, "")
		if err != nil {
			return err
		}
		want, proofPath, subject = proof.ExpectFromEntry(e), pos[0], "git commit "+e.Metadata[anchor.MetaGitCommit]
	case *sig != "" || *data != "":
		if *sig == "" || *data == "" || len(pos) != 1 {
			return usageErrorf("usage: forelock verify --sig FILE.sig --data FILE PROOF")
		}
		e, err := anchor.SignatureEntry(*sig, *data, "")
		if err != nil {
			return err
		}
		want, proofPath, subject = proof.ExpectFromEntry(e), pos[0], "signature "+*sig+" over "+*data
	default:
		if len(pos) != 2 {
			return usageErrorf("usage: forelock verify FILE PROOF | --sig FILE.sig --data FILE PROOF | --git REV PROOF")
		}
		e, err := anchor.FileEntry(pos[0], "")
		if err != nil {
			return err
		}
		want, proofPath, subject = proof.ExpectFromEntry(e), pos[1], pos[0]
	}

	var opts proof.Options
	if *pubkey != "" {
		if opts.TrustedKey, err = pqsig.ReadPublicKeyFile(*pubkey); err != nil {
			return fmt.Errorf("reading --pubkey: %w", err)
		}
	}
	opts.Quorum = *quorum
	for _, path := range witnessKeys {
		pk, err := pqsig.ReadPublicKeyFile(path)
		if err != nil {
			return fmt.Errorf("reading --witness-key %s: %w", path, err)
		}
		opts.WitnessKeys = append(opts.WitnessKeys, pk)
	}
	bundle, err := proof.ReadFile(proofPath)
	if err != nil {
		return c.verifyFailed(err)
	}
	res, err := proof.Verify(bundle, want, opts)
	if err != nil {
		return c.verifyFailed(err)
	}
	c.reportVerified(subject, res, *pubkey, len(bundle.Cosignatures))
	if *otsPath != "" {
		return c.verifyOTS(*otsPath, res.Checkpoint, otsRoots, otsHeaders, *otsExplorer)
	}
	return nil
}

// verifyFailed reports a failed verification and returns exit status 1.
func (c *cli) verifyFailed(err error) error {
	fmt.Fprintf(c.err, "FAILED: %v\n", err)
	switch {
	case errors.Is(err, proof.ErrArtifactMismatch):
		fmt.Fprintln(c.err, "  The file (or signature, or commit) you supplied is not the one this proof was issued for.")
	case errors.Is(err, proof.ErrInclusion), errors.Is(err, proof.ErrSignature):
		fmt.Fprintln(c.err, "  The proof file has been altered or corrupted, or was not produced by a genuine log.")
	case errors.Is(err, proof.ErrQuorum):
		fmt.Fprintln(c.err, "  NOT WITNESSED to the required degree: the log's checkpoint is not backed by enough trusted witnesses.")
		fmt.Fprintln(c.err, "  Without independent witnesses the log operator alone vouches for the time. Do not rely on this proof's date.")
	case errors.Is(err, proof.ErrQuorumConfig):
		fmt.Fprintln(c.err, "  The quorum cannot be reached with the witness keys given; check --witness-key and --quorum.")
	case errors.Is(err, proof.ErrKeyMismatch):
		fmt.Fprintln(c.err, "  The proof was issued by a different log than the one whose key you pinned.")
	}
	return &exitError{code: 1}
}

func (c *cli) reportVerified(subject string, res *proof.Result, pubkeyPath string, cosignatures int) {
	e := res.Entry
	fmt.Fprintf(c.out, "VALID: %s is covered by this proof\n", subject)
	fmt.Fprintf(c.out, "  type:        %s, %d bytes\n", e.Type, e.Size)
	fmt.Fprintf(c.out, "  sha256:      %s\n", e.Digests.SHA256)
	fmt.Fprintf(c.out, "  sha3-256:    %s\n", e.Digests.SHA3256)
	if e.SignedData != nil {
		fmt.Fprintf(c.out, "  signed data: %d bytes, sha256 %s\n", e.SignedData.Size, e.SignedData.Digests.SHA256)
	}
	if e.Label != "" {
		fmt.Fprintf(c.out, "  label:       %s\n", e.Label)
	}
	fmt.Fprintf(c.out, "  log entry:   #%d in a tree of %d entries (origin %s)\n", res.LeafIndex, res.Checkpoint.TreeSize, res.Checkpoint.Origin)
	fmt.Fprintf(c.out, "  recorded no later than: %s (log checkpoint time)\n", res.Checkpoint.Timestamp.UTC().Format(time.RFC3339))
	if res.KeyTrusted {
		fmt.Fprintf(c.out, "  log key:     %s (matches %s)\n", res.Fingerprint, pubkeyPath)
	} else {
		fmt.Fprintf(c.out, "  log key:     %s (NOT PINNED)\n", res.Fingerprint)
	}
	if res.WitnessQuorum > 0 {
		fmt.Fprintf(c.out, "  witnesses:   WITNESSED: %d trusted witness(es) cosigned (quorum %d met)\n", len(res.Witnesses), res.WitnessQuorum)
		for _, w := range res.Witnesses {
			fmt.Fprintf(c.out, "               %s observed it at %s\n", w.Witness[:16], w.Timestamp.UTC().Format(time.RFC3339))
		}
		fmt.Fprintf(c.out, "  witnessed no later than: %s (the time by which %d independent witness(es) had seen this checkpoint)\n",
			res.WitnessedBy.UTC().Format(time.RFC3339), res.WitnessQuorum)
		for _, n := range res.WitnessNotes {
			fmt.Fprintf(c.out, "               ignored: %s\n", n)
		}
	} else if cosignatures > 0 {
		fmt.Fprintf(c.out, "  witnesses:   NOT WITNESSED: witnesses not required (%d cosignature(s) in the proof were not checked: pass --witness-key and --quorum)\n", cosignatures)
	} else {
		fmt.Fprintf(c.out, "  witnesses:   NOT WITNESSED: witnesses not required (the proof carries no cosignatures; only the log operator vouches for the time)\n")
	}
	if res.KeyTrusted {
		return
	}
	fmt.Fprintln(c.err, "")
	fmt.Fprintln(c.err, "WARNING: the log's public key was NOT independently verified.")
	fmt.Fprintln(c.err, "  This proof was checked only against the public key embedded in the .qproof file.")
	fmt.Fprintln(c.err, "  Anyone can build a self-consistent proof with a key of their own, so this result")
	fmt.Fprintln(c.err, "  shows internal consistency, NOT that a trusted log recorded the artifact.")
	fmt.Fprintf(c.err, "  The proof claims key fingerprint %s.\n", res.Fingerprint)
	fmt.Fprintln(c.err, "  Re-run with --pubkey log.pub, using the public key you obtained from the log operator")
	fmt.Fprintln(c.err, "  through a channel you trust.")
}
