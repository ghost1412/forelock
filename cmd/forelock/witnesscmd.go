package main

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/ghost1412/forelock/internal/server"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

const defaultWitnessDir = "forelock-witness"

func (c *cli) witnessCmd(args []string) error {
	if len(args) == 0 {
		return usageErrorf("usage: forelock witness <init|serve|status> [flags]")
	}
	switch args[0] {
	case "init":
		return c.witnessInit(args[1:])
	case "serve":
		return c.witnessServe(args[1:])
	case "status":
		return c.witnessStatus(args[1:])
	}
	return usageErrorf("unknown witness command %q (want init, serve or status)", args[0])
}

func (c *cli) witnessInit(args []string) error {
	fs := c.newFlagSet("witness init")
	dir := fs.String("dir", defaultWitnessDir, "witness directory to create")
	logPub := fs.String("log-pubkey", "", "public key file of the one log this witness follows (required)")
	origin := fs.String("origin", "", "only cosign this log origin (default: fixed by the first checkpoint cosigned)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *logPub == "" {
		return usageErrorf("usage: forelock witness init --log-pubkey log.pub [--dir DIR] [--origin NAME]")
	}
	logKey, err := pqsig.ReadPublicKeyFile(*logPub)
	if err != nil {
		return fmt.Errorf("reading --log-pubkey: %w", err)
	}
	pk, err := witness.Init(*dir, logKey, *origin)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Created a new witness in %s\n", *dir)
	c.noteKeyFiles()
	fmt.Fprintf(c.out, "  key fingerprint: %s\n", pk.Fingerprint())
	fmt.Fprintf(c.out, "  follows log key: %s\n", logKey.Fingerprint())
	fmt.Fprintf(c.out, "  public key:      %s   (publish this; verifiers pass it with --witness-key)\n", filepath.Join(*dir, witness.FilePub))
	fmt.Fprintf(c.out, "  private key:     %s   (keep secret: it signs every cosignature)\n", filepath.Join(*dir, witness.FileKey))
	return nil
}

func (c *cli) witnessServe(args []string) error {
	fs := c.newFlagSet("witness serve")
	dir := fs.String("dir", defaultWitnessDir, "witness directory")
	addr := fs.String("addr", "127.0.0.1:8081", "address to listen on")
	acc := addAccessFlags(fs, "cosign", "cosign requests")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErrorf("witness serve takes no arguments")
	}
	opts, err := acc.options(*addr)
	if err != nil {
		return err
	}
	w, err := witness.Open(*dir)
	if err != nil {
		return err
	}
	defer w.Close()
	logger := slog.New(slog.NewTextHandler(c.err, nil))
	what := fmt.Sprintf("witness (key %s, follows log key %s)", w.KeyInfo().Fingerprint, w.LogKey().Fingerprint())
	return c.serveHTTP(server.NewWitness(w, logger, opts...), *addr, what)
}

func (c *cli) witnessStatus(args []string) error {
	fs := c.newFlagSet("witness status")
	dir := fs.String("dir", defaultWitnessDir, "witness directory")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErrorf("witness status takes no arguments")
	}
	w, err := witness.OpenReadOnly(*dir)
	if err != nil {
		return err
	}
	s := w.Snapshot()
	fmt.Fprintf(c.out, "Witness in %s\n", *dir)
	fmt.Fprintf(c.out, "  key fingerprint: %s\n", s.Witness.Fingerprint)
	fmt.Fprintf(c.out, "  follows log key: %s\n", s.LogKeyFingerprint)
	if s.Origin != "" {
		fmt.Fprintf(c.out, "  log origin:      %s\n", s.Origin)
	} else {
		fmt.Fprintf(c.out, "  log origin:      (not fixed yet; set by the first cosigned checkpoint)\n")
	}
	if s.State == nil {
		fmt.Fprintf(c.out, "  last cosigned:   nothing yet\n")
		return nil
	}
	cp := s.State.Checkpoint
	fmt.Fprintf(c.out, "  last cosigned:   tree size %d, root %s\n", cp.TreeSize, cp.RootHash)
	fmt.Fprintf(c.out, "    log checkpoint time:  %s\n", cp.Timestamp.UTC().Format(time.RFC3339))
	fmt.Fprintf(c.out, "    witness observed at:  %s\n", s.State.Cosignature.Timestamp.UTC().Format(time.RFC3339))
	return nil
}
