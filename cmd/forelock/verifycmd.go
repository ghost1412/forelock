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
	pubkeySLH := fs.String("pubkey-slh", "", "the log's SLH-DSA public key file (for dual-signed proofs), obtained out of band")
	requireBoth := fs.Bool("require-both", false, "fail unless the proof carries BOTH signatures and both verify under pinned keys (--pubkey and --pubkey-slh)")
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
	if *requireBoth && (*pubkey == "" || *pubkeySLH == "") {
		return usageErrorf("--require-both needs both --pubkey and --pubkey-slh (both keys must be pinned)")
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
	if *pubkeySLH != "" {
		if opts.TrustedSLHKey, err = pqsig.ReadSLHPublicKeyFile(*pubkeySLH); err != nil {
			return fmt.Errorf("reading --pubkey-slh: %w", err)
		}
	}
	opts.RequireBoth = *requireBoth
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
	c.reportVerified(subject, res, *pubkey, *pubkeySLH, len(bundle.Cosignatures))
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
	case errors.Is(err, proof.ErrSLHKeyMismatch):
		fmt.Fprintln(c.err, "  The proof names a different SLH-DSA key than the one you pinned with --pubkey-slh.")
	case errors.Is(err, proof.ErrSLHSignature):
		fmt.Fprintln(c.err, "  The SLH-DSA signature does not verify: the proof was altered or corrupted, or was not produced by a genuine log.")
	case errors.Is(err, proof.ErrNotDualSigned):
		fmt.Fprintln(c.err, "  --require-both: this proof has only the ML-DSA-65 signature (it predates dual signing, or the second signature was removed).")
		fmt.Fprintln(c.err, "  It stays valid as single-signed evidence: re-run without --require-both to accept that.")
	}
	return &exitError{code: 1}
}

func (c *cli) reportVerified(subject string, res *proof.Result, pubkeyPath, pubkeySLHPath string, cosignatures int) {
	e := res.Entry
	fmt.Fprintf(c.out, "VALID: %s is covered by this proof\n", subject)
	fmt.Fprintf(c.out, "  type:        %s, %d bytes\n", e.Type, e.Size)
	fmt.Fprintf(c.out, "  sha256:      %s\n", e.Digests.SHA256)
	fmt.Fprintf(c.out, "  sha3-256:    %s\n", e.Digests.SHA3256)
	if e.SignedData != nil {
		fmt.Fprintf(c.out, "  signed data: %d bytes, sha256 %s\n", e.SignedData.Size, e.SignedData.Digests.SHA256)
	}
	if e.Label != "" {
		fmt.Fprintf(c.out, "  label:       %s\n", safeText(e.Label))
	}
	fmt.Fprintf(c.out, "  log entry:   #%d in a tree of %d entries (origin %s)\n", res.LeafIndex, res.Checkpoint.TreeSize, res.Checkpoint.Origin)
	if res.WitnessQuorum > 0 {
		// The witnesses did not sign this time, so the operator could have put any
		// earlier date on a re-signed checkpoint: the witnessed time below is the bound.
		fmt.Fprintf(c.out, "  recorded no later than: %s (the log operator's own claim; rely on the witnessed time below)\n", res.Checkpoint.Timestamp.UTC().Format(time.RFC3339))
	} else {
		fmt.Fprintf(c.out, "  recorded no later than: %s (log checkpoint time)\n", res.Checkpoint.Timestamp.UTC().Format(time.RFC3339))
	}
	if res.KeyTrusted {
		fmt.Fprintf(c.out, "  log key:     %s (matches %s)\n", res.Fingerprint, pubkeyPath)
	} else {
		fmt.Fprintf(c.out, "  log key:     %s (NOT PINNED)\n", res.Fingerprint)
	}
	switch {
	case res.Dual:
		pinned := "NOT PINNED"
		if res.KeyTrusted {
			pinned = "PINNED"
		}
		fmt.Fprintf(c.out, "  signature 1: ML-DSA-65 VERIFIED (key %s, %s)\n", res.Fingerprint[:16], pinned)
		switch {
		case res.SLHVerified && res.SLHKeyTrusted:
			fmt.Fprintf(c.out, "  signature 2: %s VERIFIED (key %s, PINNED: matches %s)\n", pqsig.SLHParamSet, res.SLHFingerprint[:16], pubkeySLHPath)
		case res.SLHVerified:
			fmt.Fprintf(c.out, "  signature 2: %s VERIFIED (key %s, NOT PINNED: checked only against the key embedded in the proof)\n", pqsig.SLHParamSet, res.SLHFingerprint[:16])
		default:
			fmt.Fprintf(c.out, "  signature 2: %s present but NOT VERIFIED (key %s: no key embedded or supplied; pass --pubkey-slh)\n", pqsig.SLHParamSet, res.SLHFingerprint[:16])
		}
		if res.KeyTrusted && res.SLHKeyTrusted {
			fmt.Fprintf(c.out, "  dual-signed: BOTH signatures verified under pinned keys (forging the checkpoint would need breaking BOTH schemes)\n")
		} else {
			fmt.Fprintf(c.out, "  dual-signed: NOT fully pinned: with --require-both and both keys pinned this would be the strong result\n")
		}
	case pubkeySLHPath != "":
		fmt.Fprintf(c.out, "  signature 2: NOT PRESENT: this proof is single-signed (ML-DSA-65 only); --pubkey-slh %s was not used\n", pubkeySLHPath)
		fmt.Fprintf(c.err, "WARNING: --pubkey-slh was given but the proof has no SLH-DSA signature. Pass --require-both to make that a failure.\n")
	}
	if res.WitnessQuorum > 0 {
		fmt.Fprintf(c.out, "  witnesses:   WITNESSED: %d trusted witness(es) cosigned (quorum %d met)\n", len(res.Witnesses), res.WitnessQuorum)
		for _, w := range res.Witnesses {
			fmt.Fprintf(c.out, "               %s observed it at %s\n", w.Witness[:16], w.Timestamp.UTC().Format(time.RFC3339))
			if w.Witness == res.Fingerprint {
				fmt.Fprintf(c.err, "WARNING: witness %s is the log's own key: that is not an independent witness.\n", w.Witness[:16])
			}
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
	if res.Dual && !res.SLHKeyTrusted {
		fmt.Fprintln(c.err, "")
		fmt.Fprintln(c.err, "WARNING: the log's SLH-DSA key was NOT independently pinned.")
		fmt.Fprintf(c.err, "  The proof claims SLH-DSA key fingerprint %s. Re-run with --pubkey-slh slh.pub.\n", res.SLHFingerprint)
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
