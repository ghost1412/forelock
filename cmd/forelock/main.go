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
  forelock log serve  [--dir DIR] [--addr ADDR]         serve the log over HTTP
  forelock log verify [--dir DIR]                       audit a log's entries and checkpoints

  forelock anchor FILE [--dir DIR | --server URL]       anchor a file, write FILE.qproof
  forelock anchor --sig SIG --data FILE [...]           anchor a detached signature with the data it signs
  forelock anchor --git REV-RANGE [--repo PATH] [...]   anchor git commits, one proof per commit

  forelock verify FILE FILE.qproof [--pubkey log.pub]   verify a file proof, fully offline
  forelock verify --sig SIG --data FILE PROOF [...]     verify a detached-signature proof
  forelock verify --git REV PROOF [--repo PATH] [...]   verify a git commit proof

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
