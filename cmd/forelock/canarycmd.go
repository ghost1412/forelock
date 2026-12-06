package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghost1412/forelock/pkg/canary"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

const defaultSignalsFile = "signals/signals.json"

func (c *cli) canaryCmd(args []string) error {
	if len(args) == 0 {
		return usageErrorf("usage: forelock canary <status|keygen|pubkey|sign|verify> [flags]")
	}
	switch args[0] {
	case "status":
		return c.canaryStatus(args[1:])
	case "keygen":
		return c.canaryKeygen(args[1:])
	case "pubkey":
		return c.canaryPubkey(args[1:])
	case "sign":
		return c.canarySign(args[1:])
	case "verify":
		return c.canaryVerify(args[1:])
	}
	return usageErrorf("unknown canary command %q (want status, keygen, pubkey, sign or verify)", args[0])
}

func (c *cli) canaryStatus(args []string) error {
	fs := c.newFlagSet("canary status")
	file := fs.String("file", defaultSignalsFile, "signals file")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErrorf("canary status takes no arguments")
	}
	s, err := canary.ReadSignals(*file)
	if err != nil {
		return err
	}
	c.printLevel(canary.Aggregate(s.Signals), s.Signals, time.Now())
	fmt.Fprintf(c.out, "\n%s\n", s.Notice)
	return nil
}

// printLevel prints the overall level and one line per signal.
func (c *cli) printLevel(level canary.Level, signals []canary.Signal, now time.Time) {
	fmt.Fprintf(c.out, "Canary level: %s\n", level)
	fmt.Fprintln(c.out, "  rules: any alert -> ALERT; otherwise two or more watch -> WATCH; any unreviewed signal -> UNREVIEWED; otherwise GREEN")
	stale := map[string]bool{}
	for _, id := range canary.Stale(signals, now) {
		stale[id] = true
	}
	fmt.Fprintln(c.out)
	for _, sg := range signals {
		var flags []string
		if sg.NeedsReview {
			flags = append(flags, "needs maintainer review")
		}
		if stale[sg.ID] && sg.LastReviewed != "" {
			flags = append(flags, "STALE: not reviewed for over 120 days")
		}
		extra := ""
		if len(flags) > 0 {
			extra = "  [" + strings.Join(flags, "; ") + "]"
		}
		reviewed := "reviewed " + sg.LastReviewed
		if sg.LastReviewed == "" {
			reviewed = "not yet reviewed"
		}
		fmt.Fprintf(c.out, "  [%-5s] %s (%s, %s)%s\n", strings.ToUpper(string(sg.Status)), safeText(sg.Title), safeText(sg.Category), reviewed, extra)
		for _, u := range sg.Sources {
			fmt.Fprintf(c.out, "          source: %s\n", safeText(u))
		}
	}
}

func (c *cli) canaryKeygen(args []string) error {
	fs := c.newFlagSet("canary keygen")
	dir := fs.String("out-dir", ".", "directory for canary.key and canary.pub")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErrorf("canary keygen takes no arguments")
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	sk, err := pqsig.GenerateKey()
	if err != nil {
		return err
	}
	keyPath, pubPath := filepath.Join(*dir, "canary.key"), filepath.Join(*dir, "canary.pub")
	if err := pqsig.WritePrivateKeyFile(keyPath, sk); err != nil {
		return err
	}
	if err := pqsig.WritePublicKeyFile(pubPath, sk.Public()); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Created a canary signing key\n")
	c.noteKeyFiles()
	fmt.Fprintf(c.out, "  fingerprint: %s\n", sk.Public().Fingerprint())
	fmt.Fprintf(c.out, "  public key:  %s   (publish it; verifiers pin it with --pubkey)\n", pubPath)
	fmt.Fprintf(c.out, "  private key: %s   (keep secret; never commit it. In CI store it as a repository secret)\n", keyPath)
	return nil
}

func (c *cli) canaryPubkey(args []string) error {
	fs := c.newFlagSet("canary pubkey")
	key := fs.String("key", "", "private key file (required)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *key == "" {
		return usageErrorf("usage: forelock canary pubkey --key canary.key")
	}
	sk, err := pqsig.ReadPrivateKeyFile(*key)
	if err != nil {
		return fmt.Errorf("reading --key: %w", err)
	}
	_, err = c.out.Write(pqsig.MarshalPublicKey(sk.Public()))
	return err
}

func (c *cli) canarySign(args []string) error {
	fs := c.newFlagSet("canary sign")
	key := fs.String("key", "", "ML-DSA-65 private key file (required)")
	file := fs.String("file", defaultSignalsFile, "signals file")
	out := fs.String("out", "feed.json", "output feed file")
	at := fs.String("generated-at", "", "feed time as RFC 3339 (default: now); for reproducible output")
	noEmbed := fs.Bool("no-embed-key", false, "do not embed the public key in the feed")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *key == "" {
		return usageErrorf("usage: forelock canary sign --key canary.key [--file %s] [--out feed.json]", defaultSignalsFile)
	}
	sk, err := pqsig.ReadPrivateKeyFile(*key)
	if err != nil {
		return fmt.Errorf("reading --key: %w", err)
	}
	s, err := canary.ReadSignals(*file)
	if err != nil {
		return err
	}
	when := time.Now()
	if *at != "" {
		if when, err = time.Parse(time.RFC3339, *at); err != nil {
			return usageErrorf("--generated-at: %v", err)
		}
	}
	feed, err := canary.NewFeed(sk, s, when, !*noEmbed)
	if err != nil {
		return err
	}
	data, err := feed.Marshal()
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Signed %d signals: level %s\n", len(feed.Signals), feed.Level)
	fmt.Fprintf(c.out, "  feed:        %s (generated %s)\n", *out, feed.GeneratedAt.Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(c.out, "  signing key: %s\n", feed.SigningKey.Fingerprint)
	return nil
}

func (c *cli) canaryVerify(args []string) error {
	fs := c.newFlagSet("canary verify")
	pubkey := fs.String("pubkey", "", "the canary's public key file, obtained out of band")
	maxAge := fs.Duration("max-age", 0, "fail if the feed was generated longer ago than this, e.g. 72h (0: only show its age)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErrorf("usage: forelock canary verify feed.json --pubkey canary.pub [--max-age 72h]")
	}
	var trusted *pqsig.PublicKey
	if *pubkey != "" {
		if trusted, err = pqsig.ReadPublicKeyFile(*pubkey); err != nil {
			return fmt.Errorf("reading --pubkey: %w", err)
		}
	}
	feed, err := canary.ReadFeed(pos[0])
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return err
		}
		return c.canaryFailed(err)
	}
	pinned, err := feed.Verify(trusted)
	if err != nil {
		return c.canaryFailed(err)
	}
	// A signed feed stays valid forever, so an old "GREEN" can be replayed after
	// the level has changed: the age has to be looked at, or limited.
	age := time.Since(feed.GeneratedAt).Round(time.Minute)
	if *maxAge > 0 && age > *maxAge {
		return c.canaryFailed(fmt.Errorf("the feed was generated %s ago, longer than --max-age %s: it may be an old copy", age, *maxAge))
	}
	fmt.Fprintf(c.out, "VALID: canary feed %s is correctly signed\n", safeText(pos[0]))
	c.printLevel(feed.Level, feed.Signals, feed.GeneratedAt)
	fmt.Fprintf(c.out, "\n  generated:   %s (%s ago; a signed feed never expires, check that this is recent)\n", feed.GeneratedAt.UTC().Format(time.RFC3339), age)
	if pinned {
		fmt.Fprintf(c.out, "  signing key: %s (matches %s)\n", feed.SigningKey.Fingerprint, *pubkey)
	} else {
		fmt.Fprintf(c.out, "  signing key: %s (NOT PINNED)\n", feed.SigningKey.Fingerprint)
		fmt.Fprintln(c.err, "WARNING: the signing key was NOT independently verified: the feed was checked only against the key embedded in it.")
		fmt.Fprintln(c.err, "  Re-run with --pubkey canary.pub, using a public key you obtained through a channel you trust.")
	}
	fmt.Fprintf(c.out, "\n%s\n", safeText(feed.Notice))
	return nil
}

func (c *cli) canaryFailed(err error) error {
	fmt.Fprintf(c.err, "FAILED: %v\n", err)
	switch {
	case errors.Is(err, canary.ErrFeedSignature):
		fmt.Fprintln(c.err, "  The feed was altered after signing, or was not signed by this key.")
	case errors.Is(err, canary.ErrFeedKey):
		fmt.Fprintln(c.err, "  The feed was signed by a different key than the one you pinned.")
	}
	return &exitError{code: 1}
}
