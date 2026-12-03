package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ghost1412/forelock/pkg/anchor"
	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/proof"
)

func (c *cli) anchorCmd(args []string) error {
	fs := c.newFlagSet("anchor")
	dir := fs.String("dir", "", "local log directory (default ./"+defaultDir+" unless --server is given)")
	serverURL := fs.String("server", "", "URL of a remote log server instead of a local --dir")
	label := fs.String("label", "", "optional label stored in the log with the entry (not secret: it is public)")
	out := fs.String("out", "", "proof output path (default: <file>.qproof, or <sig>.qproof)")
	outDir := fs.String("out-dir", "qproofs", "directory for per-commit proofs with --git")
	pubkey := fs.String("pubkey", "", "pin the log's public key: fail unless the log signs with it")
	noEmbed := fs.Bool("no-embed-key", false, "do not embed the log public key in the proof")
	force := fs.Bool("force", false, "overwrite existing proof files")
	sig := fs.String("sig", "", "detached signature file to anchor (use with --data)")
	data := fs.String("data", "", "data file the detached signature covers")
	gitRange := fs.String("git", "", "anchor every commit in this git rev-list range")
	repo := fs.String("repo", ".", "git repository for --git")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}

	if *serverURL != "" && *dir != "" {
		return usageErrorf("--dir and --server are mutually exclusive")
	}

	// Decide the mode and build the entries; nothing is sent anywhere yet.
	var (
		entries []log.Entry
		paths   []string // proof file for each entry
	)
	switch {
	case *gitRange != "":
		if len(pos) != 0 || *sig != "" || *data != "" {
			return usageErrorf("--git cannot be combined with a file, --sig or --data")
		}
		entries, err = anchor.GitCommitEntries(c.ctx, *repo, *gitRange, *label)
		if err != nil {
			return err
		}
		for _, e := range entries {
			paths = append(paths, filepath.Join(*outDir, e.Metadata[anchor.MetaGitCommit]+".qproof"))
		}
	case *sig != "" || *data != "":
		if *sig == "" || *data == "" || len(pos) != 0 {
			return usageErrorf("usage: forelock anchor --sig FILE.sig --data FILE")
		}
		e, err := anchor.SignatureEntry(*sig, *data, *label)
		if err != nil {
			return err
		}
		entries, paths = []log.Entry{e}, []string{pick(*out, *sig+".qproof")}
	default:
		if len(pos) != 1 {
			return usageErrorf("usage: forelock anchor FILE | --sig FILE.sig --data FILE | --git REV-RANGE")
		}
		e, err := anchor.FileEntry(pos[0], *label)
		if err != nil {
			return err
		}
		entries, paths = []log.Entry{e}, []string{pick(*out, pos[0]+".qproof")}
	}
	if !*force {
		for _, p := range paths {
			if _, err := os.Lstat(p); err == nil {
				return fmt.Errorf("%s already exists (use --force to overwrite)", p)
			}
		}
	}

	var trusted *pqsig.PublicKey
	if *pubkey != "" {
		if trusted, err = pqsig.ReadPublicKeyFile(*pubkey); err != nil {
			return fmt.Errorf("reading --pubkey: %w", err)
		}
	}

	var submitter anchor.Submitter
	if *serverURL != "" {
		submitter = &anchor.Client{BaseURL: *serverURL}
	} else {
		d := *dir
		if d == "" {
			d = defaultDir
		}
		l, err := log.Open(d)
		if err != nil {
			return err
		}
		defer l.Close()
		submitter = anchor.LocalSubmitter{Log: l}
	}

	bundles, err := anchor.Anchor(c.ctx, submitter, entries, anchor.Options{TrustedKey: trusted, EmbedKey: !*noEmbed})
	if err != nil {
		return err
	}
	if *gitRange != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			return err
		}
	}
	for i, b := range bundles {
		if err := proof.WriteFile(paths[i], b, *force); err != nil {
			return err
		}
	}

	c.reportAnchored(entries, bundles, paths, *gitRange != "", trusted != nil)
	return nil
}

func pick(override, fallback string) string {
	if override != "" {
		return override
	}
	return fallback
}

func (c *cli) reportAnchored(entries []log.Entry, bundles []*proof.Bundle, paths []string, isGit, pinned bool) {
	last := bundles[len(bundles)-1]
	cp := last.Checkpoint
	if isGit {
		fmt.Fprintf(c.out, "Anchored %d git commit(s); proofs written to %s\n", len(bundles), filepath.Dir(paths[0]))
		for i, e := range entries {
			if i == 5 && len(entries) > 6 {
				fmt.Fprintf(c.out, "  ... and %d more\n", len(entries)-5)
				break
			}
			signed := ""
			if e.Metadata[anchor.MetaGitSigned] == "true" {
				signed = " (signed)"
			}
			fmt.Fprintf(c.out, "  %s%s -> %s\n", e.Metadata[anchor.MetaGitCommit], signed, paths[i])
		}
	} else {
		e := entries[0]
		fmt.Fprintf(c.out, "Anchored %s\n", e.Type)
		fmt.Fprintf(c.out, "  sha256:   %s\n", e.Digests.SHA256)
		fmt.Fprintf(c.out, "  sha3-256: %s\n", e.Digests.SHA3256)
		if e.SignedData != nil {
			fmt.Fprintf(c.out, "  signed data sha256:   %s\n", e.SignedData.Digests.SHA256)
			fmt.Fprintf(c.out, "  signed data sha3-256: %s\n", e.SignedData.Digests.SHA3256)
		}
		fmt.Fprintf(c.out, "  proof:    %s\n", paths[0])
	}
	fmt.Fprintf(c.out, "  log entry #%d, checkpoint of size %d signed %s\n", last.LeafIndex, cp.TreeSize, cp.Timestamp.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(c.out, "  log key fingerprint: %s\n", last.LogKey.Fingerprint)
	if !pinned {
		fmt.Fprintf(c.out, "Note: the log key was not pinned. Pass --pubkey log.pub to make anchoring fail if the log uses any other key.\n")
	}
	fmt.Fprintf(c.out, "Keep the proof file together with the original. Verify offline with: forelock verify <file> <proof> --pubkey log.pub\n")
}
