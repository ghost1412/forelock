package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghost1412/forelock/internal/cosigner"
	"github.com/ghost1412/forelock/internal/server"
	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

const defaultDir = "forelock-log"

func (c *cli) logCmd(args []string) error {
	if len(args) == 0 {
		return usageErrorf("usage: forelock log <init|upgrade|serve|verify> [flags]")
	}
	switch args[0] {
	case "init":
		return c.logInit(args[1:])
	case "upgrade":
		return c.logUpgrade(args[1:])
	case "serve":
		return c.logServe(args[1:])
	case "verify":
		return c.logVerify(args[1:])
	}
	return usageErrorf("unknown log command %q (want init, upgrade, serve or verify)", args[0])
}

func (c *cli) logInit(args []string) error {
	fs := c.newFlagSet("log init")
	dir := fs.String("dir", defaultDir, "log directory to create")
	origin := fs.String("origin", "", "log origin name (default: derived from the key)")
	dual := fs.Bool("dual", false, "also create an SLH-DSA-SHAKE-128s key and sign every checkpoint with both keys")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErrorf("log init takes no arguments")
	}
	var (
		pk    *pqsig.PublicKey
		slhPK *pqsig.SLHPublicKey
	)
	if *dual {
		pk, slhPK, err = log.InitDual(*dir, *origin)
	} else {
		pk, err = log.Init(*dir, *origin)
	}
	if err != nil {
		return err
	}
	rep, err := log.Verify(*dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Created a new log in %s\n", *dir)
	c.noteLogFolder(*dir)
	fmt.Fprintf(c.out, "  origin:          %s\n", rep.Latest.Origin)
	fmt.Fprintf(c.out, "  key fingerprint: %s\n", pk.Fingerprint())
	fmt.Fprintf(c.out, "  public key:      %s   (publish this; verifiers pin it with --pubkey)\n", filepath.Join(*dir, log.FilePub))
	fmt.Fprintf(c.out, "  private key:     %s   (keep secret and back it up: it signs every checkpoint)\n", filepath.Join(*dir, log.FileKey))
	if slhPK != nil {
		c.printSLHKeys(*dir, slhPK)
	}
	return nil
}

func (c *cli) printSLHKeys(dir string, slhPK *pqsig.SLHPublicKey) {
	fmt.Fprintf(c.out, "  SLH-DSA key fingerprint: %s   (%s)\n", slhPK.Fingerprint(), pqsig.SLHParamSet)
	fmt.Fprintf(c.out, "  SLH-DSA public key:      %s   (publish this too; verifiers pin it with --pubkey-slh)\n", filepath.Join(dir, log.FileSLHPub))
	fmt.Fprintf(c.out, "  SLH-DSA private key:     %s   (keep secret and back it up)\n", filepath.Join(dir, log.FileSLHKey))
}

func (c *cli) logUpgrade(args []string) error {
	fs := c.newFlagSet("log upgrade")
	dir := fs.String("dir", defaultDir, "log directory")
	dual := fs.Bool("dual", false, "upgrade to dual signing (ML-DSA-65 + SLH-DSA-SHAKE-128s); required")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || !*dual {
		return usageErrorf("usage: forelock log upgrade --dual [--dir DIR]")
	}
	before, err := log.Verify(*dir)
	if err != nil {
		return fmt.Errorf("refusing to upgrade a log that does not verify: %w", err)
	}
	slhPK, err := log.Upgrade(*dir)
	if err != nil {
		return err
	}
	rep, err := log.Verify(*dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Upgraded the log in %s to dual signing\n", *dir)
	c.noteLogFolder(*dir)
	fmt.Fprintf(c.out, "  history:    %d earlier checkpoint(s) left untouched (ML-DSA-65 only)\n", before.Checkpoints)
	fmt.Fprintf(c.out, "  new:        every checkpoint from size %d on carries both signatures\n", rep.Latest.TreeSize)
	fmt.Fprintf(c.out, "  key fingerprint: %s\n", rep.KeyFingerprint)
	c.printSLHKeys(*dir, slhPK)
	return nil
}

func (c *cli) logServe(args []string) error {
	fs := c.newFlagSet("log serve")
	dir := fs.String("dir", defaultDir, "log directory")
	addr := fs.String("addr", "127.0.0.1:8080", "address to listen on")
	var witnesses multiFlag
	fs.Var(&witnesses, "witness", "URL of a witness to request cosignatures from (repeatable)")
	interval := fs.Duration("witness-interval", cosigner.DefaultInterval, "how often failed or pending witness requests are retried")
	witnessTokens := fs.String("witness-token-file", "", "file of lines `URL TOKEN`: the token to send to each witness that needs one")
	acc := addAccessFlags(fs, "append", "appends")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErrorf("log serve takes no arguments")
	}
	accessOpts, err := acc.options(*addr)
	if err != nil {
		return err
	}
	var witnessTok map[string]string
	if *witnessTokens != "" {
		if witnessTok, err = readURLTokens(*witnessTokens); err != nil {
			return fmt.Errorf("reading --witness-token-file: %w", err)
		}
	}
	l, err := log.Open(*dir)
	if err != nil {
		return err
	}
	defer l.Close()
	c.warnOpenFolder(*dir)
	logger := slog.New(slog.NewTextHandler(c.err, nil))

	opts := accessOpts
	runCtx, stopCosigner := context.WithCancel(c.ctx)
	defer stopCosigner()
	cosDone := make(chan struct{})
	close0 := func() {}
	if _, statErr := os.Stat(filepath.Join(*dir, cosigner.FileCosignatures)); len(witnesses) > 0 || statErr == nil {
		cos, err := cosigner.New(l, *dir, witnesses, cosigner.Options{Interval: *interval, Logger: logger, Tokens: witnessTok})
		if err != nil {
			return err
		}
		close0 = func() { stopCosigner(); <-cosDone; cos.Close() }
		go func() { defer close(cosDone); cos.Run(runCtx) }()
		cos.Notify()
		opts = append(opts, server.WithCosigner(cos))
	} else {
		close(cosDone)
	}
	defer close0()

	banner := fmt.Sprintf("log %q (key %s)", l.Origin(), l.KeyInfo().Fingerprint)
	if l.Dual() {
		banner = fmt.Sprintf("log %q (dual-signed: key %s + SLH-DSA key %s)", l.Origin(), l.KeyInfo().Fingerprint, l.KeyInfo().SLHFingerprint)
	}
	if len(witnesses) > 0 {
		banner += fmt.Sprintf(" with %d witness(es)", len(witnesses))
	}
	return c.serveHTTP(server.New(l, logger, opts...), *addr, banner)
}

// serveHTTP serves h on addr until the command's context is cancelled.
func (c *cli) serveHTTP(h http.Handler, addr, what string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	fmt.Fprintf(c.out, "Serving %s on http://%s\n", what, ln.Addr())

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-c.ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	fmt.Fprintln(c.out, "Shut down cleanly.")
	return nil
}

func (c *cli) logVerify(args []string) error {
	fs := c.newFlagSet("log verify")
	dir := fs.String("dir", defaultDir, "log directory")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErrorf("log verify takes no arguments")
	}
	rep, err := log.Verify(*dir)
	if err != nil {
		fmt.Fprintf(c.err, "FAILED: log in %s is NOT intact: %v\n", *dir, err)
		return &exitError{code: 1}
	}
	fmt.Fprintf(c.out, "OK: log in %s is intact\n", *dir)
	fmt.Fprintf(c.out, "  entries:     %d (tree rebuilt from scratch)\n", rep.Entries)
	fmt.Fprintf(c.out, "  checkpoints: %d, all signed by key %s and consistent with each other\n", rep.Checkpoints, rep.KeyFingerprint)
	fmt.Fprintf(c.out, "  latest:      size %d, root %s, %s\n", rep.Latest.TreeSize, rep.Latest.RootHash, rep.Latest.Timestamp.UTC().Format(time.RFC3339))
	if rep.SLHKeyFingerprint != "" {
		fmt.Fprintf(c.out, "  dual:        %d of %d checkpoints also verified under SLH-DSA key %s (the older ones are ML-DSA-65 only)\n",
			rep.DualCheckpoints, rep.Checkpoints, rep.SLHKeyFingerprint)
	}
	return nil
}

// readTokens returns the non-blank lines of path.
func readTokens(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var tokens []string
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			tokens = append(tokens, t)
		}
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("%s holds no token", path)
	}
	return tokens, nil
}

// loopbackAddr reports whether a listen address is reachable only from this
// machine.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// accessFlags are the flags that control who may write to a served log or
// witness, and how fast.
type accessFlags struct {
	verb           string // "append" or "cosign"
	tokenFile      *string
	open           *bool
	rate, readRate *float64
}

func addAccessFlags(fs *flag.FlagSet, verb, what string) *accessFlags {
	return &accessFlags{
		verb:      verb,
		tokenFile: fs.String("token-file", "", "file of tokens, one per line; "+verb+"ing then needs one of them"),
		open:      fs.Bool("open-"+verb, false, "let anyone who can reach a non-local address "+verb+", without a token"),
		rate:      fs.Float64("rate", 5, what+" per second allowed to each client address (0: no limit)"),
		readRate:  fs.Float64("read-rate", 50, "reads per second allowed to each client address (0: no limit)"),
	}
}

// options turns the flags into server options, refusing an address other
// machines can reach unless there is a token file or the open flag.
func (a *accessFlags) options(addr string) ([]server.Option, error) {
	var tokens []string
	if *a.tokenFile != "" {
		var err error
		if tokens, err = readTokens(*a.tokenFile); err != nil {
			return nil, fmt.Errorf("reading --token-file: %w", err)
		}
	} else if !*a.open && !loopbackAddr(addr) {
		return nil, usageErrorf("%s is reachable from other machines: give --token-file, or --open-%s to let anyone %s", addr, a.verb, a.verb)
	}
	return []server.Option{server.WithTokens(tokens), server.WithRateLimit(*a.rate, *a.readRate)}, nil
}

// readURLTokens reads lines of "URL TOKEN".
func readURLTokens(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		u, t, ok := strings.Cut(line, " ")
		if t = strings.TrimSpace(t); !ok || t == "" {
			return nil, fmt.Errorf("line %q is not URL TOKEN", u)
		}
		out[u] = t
	}
	return out, nil
}
