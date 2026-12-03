// Command forelock is the Forelock command line: it anchors files, detached
// signatures and git commits in a post-quantum signed transparency log and
// verifies the resulting proofs offline.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

const usageText = `forelock - prove your files, signatures and commits existed before Q-Day

Usage:
  forelock log init   [--dir DIR] [--origin NAME]       create a new log and its ML-DSA-65 key
                      [--dual]                          ... plus an SLH-DSA key: every checkpoint gets both signatures
  forelock log upgrade --dual [--dir DIR]               add SLH-DSA dual signing to an existing log (history untouched)
  forelock log serve  [--dir DIR] [--addr ADDR]         serve the log over HTTP
                      [--witness URL ...]               ... and collect witness cosignatures
  forelock log verify [--dir DIR]                       audit a log's entries and checkpoints

  forelock witness init   --log-pubkey FILE [--dir DIR] create a witness (ML-DSA-65 key) for one log
  forelock witness serve  [--dir DIR] [--addr ADDR]     serve POST /v1/cosign and GET /v1/state
  forelock witness status [--dir DIR]                   show the witness key and last cosigned checkpoint

  forelock anchor FILE [--dir DIR | --server URL]       anchor a file, write FILE.qproof
  forelock anchor --sig SIG --data FILE [...]           anchor a detached signature with the data it signs
  forelock anchor --git REV-RANGE [--repo PATH] [...]   anchor git commits, one proof per commit
  forelock anchor ... --server URL --wait-witnesses     also put witness cosignatures into the proof

  forelock verify FILE FILE.qproof [--pubkey log.pub]   verify a file proof, fully offline
  forelock verify --sig SIG --data FILE PROOF [...]     verify a detached-signature proof
  forelock verify --git REV PROOF [--repo PATH] [...]   verify a git commit proof
  forelock verify ... --witness-key FILE ... --quorum K require K trusted witnesses to have cosigned
  forelock verify ... --pubkey-slh FILE [--require-both] check the second (SLH-DSA) signature; --require-both
                                                        fails unless both signatures verify under pinned keys

  forelock feed append --server URL --pubkey FILE       append the log's latest checkpoint to checkpoints-feed/
  forelock feed verify FILE --pubkey FILE               audit a checkpoint feed file

  forelock ots stamp [CHECKPOINT_FILE | --dir DIR]      timestamp the latest checkpoint with OpenTimestamps (third-party calendars)
  forelock ots upgrade FILE.ots|DIR ...                 fetch completed proofs from the calendars
  forelock ots verify FILE.ots [--checkpoint FILE]      recompute the hash path; Bitcoin is only confirmed with
                      [--block-header-file F | --bitcoin-merkle-root HEX | --explorer URL]   data you supply
  forelock verify ... --ots FILE.ots                    also check an .ots stamps the proof's checkpoint

  forelock canary status [--file signals/signals.json]  show the canary level and signals
  forelock canary keygen [--out-dir DIR]                create a feed signing key (ML-DSA-65)
  forelock canary sign --key FILE [--out feed.json]     sign the signals into a feed
  forelock canary verify feed.json --pubkey FILE        verify a signed feed

  forelock version

Run "forelock <command> -h" for the flags of a command.
`

// exitError is returned by commands to request a specific exit status. An
// empty message means the command has already reported the problem.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

// usageErrorf reports misuse of the command line (exit status 2).
func usageErrorf(format string, args ...any) error {
	return &exitError{code: 2, msg: fmt.Sprintf(format, args...)}
}

// cli carries the process-level context so commands can be driven by tests.
type cli struct {
	ctx context.Context
	out io.Writer
	err io.Writer
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run executes one forelock invocation and returns the process exit status:
// 0 success, 1 failure (including failed verification), 2 usage error.
func run(ctx context.Context, args []string, out, errw io.Writer) int {
	c := &cli{ctx: ctx, out: out, err: errw}
	err := c.dispatch(args)
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	var ee *exitError
	if errors.As(err, &ee) {
		if ee.msg != "" {
			fmt.Fprintf(errw, "forelock: %s\n", ee.msg)
		}
		return ee.code
	}
	fmt.Fprintf(errw, "forelock: %v\n", err)
	return 1
}

func (c *cli) dispatch(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(c.err, usageText)
		return &exitError{code: 2}
	}
	switch args[0] {
	case "log":
		return c.logCmd(args[1:])
	case "anchor":
		return c.anchorCmd(args[1:])
	case "verify":
		return c.verifyCmd(args[1:])
	case "witness":
		return c.witnessCmd(args[1:])
	case "feed":
		return c.feedCmd(args[1:])
	case "canary":
		return c.canaryCmd(args[1:])
	case "ots":
		return c.otsCmd(args[1:])
	case "version", "--version":
		fmt.Fprintln(c.out, "forelock", version)
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(c.out, usageText)
		return nil
	}
	fmt.Fprint(c.err, usageText)
	return usageErrorf("unknown command %q", args[0])
}

// newFlagSet returns a FlagSet that reports problems to stderr and lets the
// caller handle them.
func (c *cli) newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(c.err)
	return fs
}

// parseFlags parses args allowing flags before, between and after positional
// arguments (the standard flag package stops at the first positional).
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, &exitError{code: 2}
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

// multiFlag is a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string     { return fmt.Sprint(*m) }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
