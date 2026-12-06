package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ghost1412/forelock/internal/readcap"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ghost1412/forelock/pkg/anchor"
	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/ots"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/proof"
	"github.com/ghost1412/forelock/pkg/witness"
)

func (c *cli) otsCmd(args []string) error {
	if len(args) == 0 {
		return usageErrorf("usage: forelock ots <stamp|upgrade|verify> [flags]")
	}
	switch args[0] {
	case "stamp":
		return c.otsStamp(args[1:])
	case "upgrade":
		return c.otsUpgrade(args[1:])
	case "verify":
		return c.otsVerify(args[1:])
	}
	return usageErrorf("unknown ots command %q (want stamp, upgrade or verify)", args[0])
}

// loadCheckpoint reads a signed checkpoint from a checkpoint JSON file (a
// log's checkpoint, or a cosigned checkpoint as served by a log), a .qproof
// bundle, or a checkpoint feed (the newest record is used).
func loadCheckpoint(path string) (log.SignedCheckpoint, string, error) {
	var zero log.SignedCheckpoint
	data, err := os.ReadFile(path)
	if err != nil {
		return zero, "", err
	}
	data = bytes.TrimSpace(data)
	type probe struct {
		Format     string          `json:"format"`
		Origin     string          `json:"origin"`
		Checkpoint json.RawMessage `json:"checkpoint"`
	}
	strict := func(raw []byte, v any) error {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		return dec.Decode(v)
	}
	var p probe
	whole := json.Unmarshal(data, &p) == nil
	if !whole {
		// A feed is one JSON record per line: take the newest.
		last := data[bytes.LastIndexByte(data, '\n')+1:]
		if err := json.Unmarshal(last, &p); err != nil || p.Format != anchor.FeedFormat {
			return zero, "", fmt.Errorf("%s is not a checkpoint file, .qproof bundle or checkpoint feed", path)
		}
		data = last
	}
	switch {
	case p.Format == proof.Format:
		b, err := proof.Parse(data)
		if err != nil {
			return zero, "", err
		}
		return b.Checkpoint, "checkpoint inside " + path, nil
	case p.Format == anchor.FeedFormat:
		var rec anchor.FeedRecord
		if err := strict(data, &rec); err != nil {
			return zero, "", fmt.Errorf("%s: %w", path, err)
		}
		return rec.Checkpoint, "newest record of feed " + path, nil
	case len(p.Checkpoint) > 0:
		var cp log.SignedCheckpoint
		if err := strict(p.Checkpoint, &cp); err != nil {
			return zero, "", fmt.Errorf("%s: %w", path, err)
		}
		return cp, "checkpoint in " + path, nil
	case p.Origin != "":
		var cp log.SignedCheckpoint
		if err := strict(data, &cp); err != nil {
			return zero, "", fmt.Errorf("%s: %w", path, err)
		}
		return cp, "checkpoint file " + path, nil
	}
	return zero, "", fmt.Errorf("%s is not a checkpoint file, .qproof bundle or checkpoint feed", path)
}

func (c *cli) otsStamp(args []string) error {
	fs := c.newFlagSet("ots stamp")
	dir := fs.String("dir", defaultDir, "local log directory whose latest checkpoint is stamped (when no checkpoint file is given)")
	outDir := fs.String("out-dir", anchor.OTSDir, "directory for the <checkpoint-digest>.ots sidecar files")
	var cals multiFlag
	fs.Var(&cals, "calendar", "calendar server URL to submit to (repeatable; replaces the default public list)")
	timeout := fs.Duration("timeout", ots.DefaultTimeout, "per-calendar request timeout")
	minOK := fs.Int("min-calendars", 1, "fail unless at least this many calendars accepted the digest")
	pubkey := fs.String("pubkey", "", "the log's public key file: if given, the checkpoint's signature is checked before stamping")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usageErrorf("usage: forelock ots stamp [CHECKPOINT_FILE | --dir LOGDIR] [--out-dir DIR] [--calendar URL ...]")
	}
	var (
		cp     log.SignedCheckpoint
		source string
	)
	if len(pos) == 1 {
		if cp, source, err = loadCheckpoint(pos[0]); err != nil {
			return err
		}
	} else {
		rep, err := log.Verify(*dir)
		if err != nil {
			return fmt.Errorf("reading the log in %s: %w", *dir, err)
		}
		cp, source = rep.Latest, "latest checkpoint of the log in "+*dir
	}
	a := &anchor.OTS{
		Dir:     *outDir,
		Stamper: ots.Stamper{Calendars: cals, Timeout: *timeout, MinOK: *minOK},
		OnResults: func(rs []ots.CalendarResult) {
			for _, r := range rs {
				if r.Err != nil {
					fmt.Fprintf(c.err, "  calendar %s: FAILED: %v\n", r.URL, r.Err)
				} else {
					fmt.Fprintf(c.out, "  calendar %s: accepted\n", r.URL)
				}
			}
		},
	}
	if *pubkey != "" {
		if a.LogKey, err = pqsig.ReadPublicKeyFile(*pubkey); err != nil {
			return fmt.Errorf("reading --pubkey: %w", err)
		}
	}
	digest, err := anchor.CheckpointDigest(cp.Checkpoint)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Stamping %s\n", source)
	fmt.Fprintf(c.out, "  origin %s, size %d, root %s, %s\n", cp.Origin, cp.TreeSize, cp.RootHash, cp.Timestamp.UTC().Format(time.RFC3339))
	fmt.Fprintf(c.out, "  sha256 of the canonical checkpoint: %s\n", hex.EncodeToString(digest))
	if *pubkey == "" && len(pos) == 1 {
		fmt.Fprintln(c.err, "note: the checkpoint's signature was not checked (pass --pubkey log.pub to check it before stamping)")
	}
	loc, err := a.Publish(c.ctx, witness.CosignedCheckpoint{Checkpoint: cp})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Wrote %s\n", loc)
	fmt.Fprintln(c.out, "The timestamp is PENDING: it proves nothing about Bitcoin yet. A calendar needs several")
	fmt.Fprintln(c.out, "hours to commit it to a Bitcoin block. Later run `forelock ots upgrade` on the file.")
	return nil
}

// otsFiles expands arguments (files or directories) into .ots file paths.
func otsFiles(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		st, err := os.Stat(a)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			out = append(out, a)
			continue
		}
		m, err := filepath.Glob(filepath.Join(a, "*.ots"))
		if err != nil {
			return nil, err
		}
		out = append(out, m...)
	}
	return out, nil
}

func (c *cli) otsUpgrade(args []string) error {
	fs := c.newFlagSet("ots upgrade")
	var cals multiFlag
	fs.Var(&cals, "calendar", "extra calendar URL whose pending attestations may be contacted (repeatable; the public calendars are allowed by default)")
	timeout := fs.Duration("timeout", ots.DefaultTimeout, "per-calendar request timeout")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return usageErrorf("usage: forelock ots upgrade FILE.ots|DIR ... [--calendar URL ...]")
	}
	files, err := otsFiles(pos)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Fprintln(c.out, "no .ots files found")
		return nil
	}
	up := &ots.Upgrader{Allow: append(append([]string(nil), ots.DefaultCalendarPatterns...), cals...), Timeout: *timeout}
	failed := false
	for _, path := range files {
		if err := c.upgradeOne(up, path); err != nil {
			fmt.Fprintf(c.err, "%s: FAILED: %v\n", path, err)
			failed = true
		}
	}
	if failed {
		return &exitError{code: 1}
	}
	return nil
}

func (c *cli) upgradeOne(up *ots.Upgrader, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	f, err := ots.Parse(data)
	if err != nil {
		return err
	}
	items, changed, err := up.Upgrade(c.ctx, f)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		fmt.Fprintf(c.out, "%s: nothing pending (unchanged)\n", path)
		return nil
	}
	for _, it := range items {
		line := fmt.Sprintf("  %s: %s", it.URI, it.Status)
		if it.Detail != "" && it.Status != ots.StatusPending {
			line += " (" + it.Detail + ")"
		}
		fmt.Fprintln(c.out, line)
	}
	if !changed {
		fmt.Fprintf(c.out, "%s: unchanged (nothing completed yet; try again later)\n", path)
		return nil
	}
	out, err := f.Marshal()
	if err != nil {
		return err
	}
	if _, err := ots.Parse(out); err != nil {
		return fmt.Errorf("refusing to write a file that does not parse back: %w", err)
	}
	if err := anchor.WriteFileAtomic(path, out); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%s: updated. Bitcoin attestations are CLAIMS until you check them: run `forelock ots verify %s`\n", path, path)
	return nil
}

// otsEvidence turns the opt-in verification flags into Bitcoin evidence that
// the verifier obtained themselves.
func (c *cli) otsEvidence(roots, headers []string, explorer string, f *ots.File) ([]ots.Evidence, error) {
	var evs []ots.Evidence
	for _, r := range roots {
		var height *uint64
		hexRoot := r
		if h, rest, ok := strings.Cut(r, ":"); ok {
			n, err := strconv.ParseUint(h, 10, 32)
			if err != nil {
				return nil, usageErrorf("--bitcoin-merkle-root %q: want HEX or HEIGHT:HEX", r)
			}
			height, hexRoot = &n, rest
		}
		root, err := ots.ParseMerkleRoot(hexRoot)
		if err != nil {
			return nil, usageErrorf("--bitcoin-merkle-root %q: %v", r, err)
		}
		evs = append(evs, ots.Evidence{Height: height, MerkleRoot: root, Source: "merkle root you supplied"})
	}
	for _, p := range headers {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		h, err := ots.ParseHeader(data)
		if err != nil {
			return nil, fmt.Errorf("--block-header-file %s: %w", p, err)
		}
		evs = append(evs, h.Evidence("block header you supplied ("+p+", block hash "+h.Hash()+")"))
	}
	if explorer != "" {
		fmt.Fprintln(c.err, "")
		fmt.Fprintf(c.err, "NOTICE: --explorer %s\n", explorer)
		fmt.Fprintln(c.err, "  You are asking a third-party web service which merkle root and time Bitcoin block")
		fmt.Fprintln(c.err, "  headers have. That service (and anyone who can intercept or alter its answers) can")
		fmt.Fprintln(c.err, "  make a false timestamp look confirmed. For a check that does not rest on it, use a")
		fmt.Fprintln(c.err, "  header from your own Bitcoin node with --block-header-file.")
		fmt.Fprintln(c.err, "")
		leaves, _ := f.Leaves()
		seen := map[uint64]bool{}
		ex := &ots.Explorer{BaseURL: explorer}
		for _, l := range leaves {
			if l.Attestation.Kind() != ots.KindBitcoin || seen[l.Attestation.Height()] {
				continue
			}
			h := l.Attestation.Height()
			seen[h] = true
			ev, err := ex.Evidence(c.ctx, h)
			if err != nil {
				return nil, fmt.Errorf("explorer lookup of block %d: %w", h, err)
			}
			evs = append(evs, ev)
		}
	}
	return evs, nil
}

// otsReport prints what an .ots file establishes about digest. It returns an
// exitError(1) if the file does not stamp digest, or if the caller supplied
// evidence and none of it confirmed a Bitcoin attestation.
func (c *cli) otsReport(path string, f *ots.File, digest []byte, bound string, evidence []ots.Evidence) error {
	rep, err := f.Check(digest, evidence)
	if err != nil {
		fmt.Fprintf(c.err, "FAILED: %s: %v\n", path, err)
		fmt.Fprintln(c.err, "  This .ots file is for a different checkpoint (or has been altered).")
		return &exitError{code: 1}
	}
	fmt.Fprintf(c.out, "OpenTimestamps file %s\n", path)
	fmt.Fprintf(c.out, "  stamps sha256 %s (%s)\n", hex.EncodeToString(digest), bound)
	var bitcoin, pending int
	for i, fd := range rep.Findings {
		switch fd.Kind {
		case ots.KindPending:
			pending++
			fmt.Fprintf(c.out, "  attestation %d: PENDING at calendar %s\n", i+1, fd.Attestation.URI())
			fmt.Fprintln(c.out, "      not in Bitcoin yet; run `forelock ots upgrade` to fetch the completed proof")
		case ots.KindBitcoin:
			bitcoin++
			fmt.Fprintf(c.out, "  attestation %d: Bitcoin block %d\n", i+1, fd.Attestation.Height())
			fmt.Fprintf(c.out, "      the hash path from the checkpoint digest commits to merkle root %s\n", fd.ExpectedMerkleRoot())
			if fd.Confirmed {
				fmt.Fprintf(c.out, "      CONFIRMED: equals the merkle root of the block data from: %s\n", fd.ConfirmedBy)
				if !fd.BlockTime.IsZero() {
					fmt.Fprintf(c.out, "      block time %s\n", fd.BlockTime.Format(time.RFC3339))
				}
			} else {
				fmt.Fprintln(c.out, "      not independently checked against Bitcoin (compare the merkle root with the block's")
				fmt.Fprintln(c.out, "      header from your own node: --block-header-file or --bitcoin-merkle-root)")
			}
		case ots.KindLitecoin:
			fmt.Fprintf(c.out, "  attestation %d: %s (ignored)\n", i+1, fd.Attestation)
		default:
			fmt.Fprintf(c.out, "  attestation %d: %s (ignored)\n", i+1, fd.Attestation)
		}
	}
	for _, p := range rep.Problems {
		fmt.Fprintf(c.out, "  note: %v\n", p)
	}
	if len(rep.Findings) == 0 {
		fmt.Fprintln(c.out, "  the file contains no attestations")
	}
	fmt.Fprintln(c.out, "  the hash path from the digest to every attestation above was recomputed here (SHA-256 only)")

	if rep.Confirmed > 0 {
		var best *ots.Finding
		for i := range rep.Findings {
			fd := &rep.Findings[i]
			if !fd.Confirmed {
				continue
			}
			if best == nil || (!fd.BlockTime.IsZero() && (best.BlockTime.IsZero() || fd.BlockTime.Before(best.BlockTime))) {
				best = fd
			}
		}
		when := fmt.Sprintf("Bitcoin block %d (as claimed by the proof)", best.Attestation.Height())
		if !best.BlockTime.IsZero() {
			when = fmt.Sprintf("%s (Bitcoin block %d, time from the header you supplied)", best.BlockTime.Format(time.RFC3339), best.Attestation.Height())
		}
		fmt.Fprintf(c.out, "  checkpoint existed no later than %s\n", when)
		fmt.Fprintln(c.out, "  Note: a lower bound on the checkpoint's age only. It is as good as the block data you supplied (it must be a real")
		fmt.Fprintln(c.out, "  block of the Bitcoin chain), and a block's time is set by its miner and is only roughly accurate.")
		return nil
	}
	if len(evidence) > 0 {
		fmt.Fprintf(c.err, "FAILED: none of the Bitcoin data you supplied matches a Bitcoin attestation of this file\n")
		if bitcoin == 0 {
			fmt.Fprintln(c.err, "  The file has no Bitcoin attestation yet (pending only); run `forelock ots upgrade` first.")
		}
		return &exitError{code: 1}
	}
	switch {
	case bitcoin > 0:
		fmt.Fprintln(c.out, "  STATUS: UNCHECKED. The file claims a Bitcoin timestamp but nothing here has checked it against Bitcoin;")
		fmt.Fprintln(c.out, "  no time bound is claimed.")
	case pending > 0:
		fmt.Fprintln(c.out, "  STATUS: PENDING. Nothing is anchored in Bitcoin yet; no time bound is claimed.")
	default:
		fmt.Fprintln(c.out, "  STATUS: NO USABLE ATTESTATION; no time bound is claimed.")
	}
	return nil
}

func (c *cli) otsVerify(args []string) error {
	fs := c.newFlagSet("ots verify")
	cpPath := fs.String("checkpoint", "", "checkpoint file, .qproof or feed whose digest the .ots must stamp")
	digestHex := fs.String("digest", "", "hex SHA-256 of the canonical checkpoint the .ots must stamp")
	pubkey := fs.String("pubkey", "", "the log's public key file: if given with --checkpoint, its signature is checked")
	var roots, headers multiFlag
	fs.Var(&roots, "bitcoin-merkle-root", "merkle root of the Bitcoin block (64 hex, as printed by explorers and bitcoin-cli), optionally HEIGHT:HEX; repeatable")
	fs.Var(&headers, "block-header-file", "file with a Bitcoin block header (80 raw bytes or 160 hex digits) from your own node; repeatable")
	explorer := fs.String("explorer", "", "base URL of an Esplora-compatible block explorer API to ask for block data (adds trust in that service)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || (*cpPath != "" && *digestHex != "") {
		return usageErrorf("usage: forelock ots verify FILE.ots [--checkpoint FILE | --digest HEX] [--block-header-file FILE | --bitcoin-merkle-root HEX | --explorer URL]")
	}
	f, err := readOTS(pos[0])
	if err != nil {
		return c.otsFailed(pos[0], err)
	}
	var (
		digest []byte
		bound  string
	)
	switch {
	case *cpPath != "":
		cp, src, err := loadCheckpoint(*cpPath)
		if err != nil {
			return err
		}
		if *pubkey != "" {
			pk, err := pqsig.ReadPublicKeyFile(*pubkey)
			if err != nil {
				return fmt.Errorf("reading --pubkey: %w", err)
			}
			if err := cp.Verify(pk); err != nil {
				fmt.Fprintf(c.err, "FAILED: %v\n", err)
				return &exitError{code: 1}
			}
		} else {
			fmt.Fprintln(c.err, "note: the checkpoint's signature was not checked (pass --pubkey log.pub)")
		}
		if digest, err = anchor.CheckpointDigest(cp.Checkpoint); err != nil {
			return err
		}
		bound = "the digest of the " + src
	case *digestHex != "":
		if digest, err = hex.DecodeString(*digestHex); err != nil || len(digest) != 32 {
			return usageErrorf("--digest must be 64 hex digits")
		}
		bound = "the digest you supplied"
	default:
		digest = f.Digest
		bound = "taken from the .ots file itself: NOT bound to any checkpoint; pass --checkpoint or --digest"
	}
	ev, err := c.otsEvidence(roots, headers, *explorer, f)
	if err != nil {
		return err
	}
	return c.otsReport(pos[0], f, digest, bound, ev)
}

func readOTS(path string) (*ots.File, error) {
	data, err := readcap.File(path, ots.MaxFileSize)
	if err != nil {
		return nil, err
	}
	return ots.Parse(data)
}

func (c *cli) otsFailed(path string, err error) error {
	if errors.Is(err, ots.ErrFormat) {
		fmt.Fprintf(c.err, "FAILED: %s: %v\n", path, err)
		return &exitError{code: 1}
	}
	return err
}

// verifyOTS is the `forelock verify --ots` step: the proof itself has been
// verified; now check that the .ots stamps its checkpoint.
func (c *cli) verifyOTS(path string, cp log.SignedCheckpoint, roots, headers []string, explorer string) error {
	fmt.Fprintln(c.out, "")
	f, err := readOTS(path)
	if err != nil {
		return c.otsFailed(path, err)
	}
	digest, err := anchor.CheckpointDigest(cp.Checkpoint)
	if err != nil {
		return err
	}
	ev, err := c.otsEvidence(roots, headers, explorer, f)
	if err != nil {
		return err
	}
	return c.otsReport(path, f, digest, "the digest of this proof's checkpoint", ev)
}
