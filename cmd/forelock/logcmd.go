package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/ghost1412/forelock/internal/server"
	"github.com/ghost1412/forelock/pkg/log"
)

const defaultDir = "forelock-log"

func (c *cli) logCmd(args []string) error {
	if len(args) == 0 {
		return usageErrorf("usage: forelock log <init|serve|verify> [flags]")
	}
	switch args[0] {
	case "init":
		return c.logInit(args[1:])
	case "serve":
		return c.logServe(args[1:])
	case "verify":
		return c.logVerify(args[1:])
	}
	return usageErrorf("unknown log command %q (want init, serve or verify)", args[0])
}

func (c *cli) logInit(args []string) error {
	fs := c.newFlagSet("log init")
	dir := fs.String("dir", defaultDir, "log directory to create")
	origin := fs.String("origin", "", "log origin name (default: derived from the key)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErrorf("log init takes no arguments")
	}
	pk, err := log.Init(*dir, *origin)
	if err != nil {
		return err
	}
	rep, err := log.Verify(*dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Created a new log in %s\n", *dir)
	fmt.Fprintf(c.out, "  origin:          %s\n", rep.Latest.Origin)
	fmt.Fprintf(c.out, "  key fingerprint: %s\n", pk.Fingerprint())
	fmt.Fprintf(c.out, "  public key:      %s   (publish this; verifiers pin it with --pubkey)\n", filepath.Join(*dir, log.FilePub))
	fmt.Fprintf(c.out, "  private key:     %s   (keep secret and back it up: it signs every checkpoint)\n", filepath.Join(*dir, log.FileKey))
	return nil
}

func (c *cli) logServe(args []string) error {
	fs := c.newFlagSet("log serve")
	dir := fs.String("dir", defaultDir, "log directory")
	addr := fs.String("addr", "127.0.0.1:8080", "address to listen on")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErrorf("log serve takes no arguments")
	}
	l, err := log.Open(*dir)
	if err != nil {
		return err
	}
	defer l.Close()
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           server.New(l, slog.New(slog.NewTextHandler(c.err, nil))),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	fmt.Fprintf(c.out, "Serving log %q (key %s) on http://%s\n", l.Origin(), l.KeyInfo().Fingerprint, ln.Addr())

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
	return nil
}
