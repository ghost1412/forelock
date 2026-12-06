package main

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/ghost1412/forelock/pkg/log"
)

// keyFileNotice returns a one-line notice about how private key files are
// protected on the given operating system, or "" when the system enforces Unix
// file modes (where Forelock writes private keys with mode 0600). Windows
// ignores mode bits, so the protection there is the folder's access rules.
func keyFileNotice(goos string) string {
	if goos != "windows" {
		return ""
	}
	return "note: Windows does not enforce file modes, so the private key is only as private as its folder. " +
		"Keep this folder out of shared or synced locations (see docs/threat-model.md#private-key-files-on-windows)."
}

// noteKeyFiles prints the notice on stderr after a private key was written.
func (c *cli) noteKeyFiles() {
	if n := keyFileNotice(runtime.GOOS); n != "" {
		fmt.Fprintln(c.err, n)
	}
}

// noteLogFolder prints the key notice after a log's keys were written to dir.
// On Windows, where Forelock restricts the folder to the current user, it says
// so, unless the folder turns out to be open to others.
func (c *cli) noteLogFolder(dir string) {
	if runtime.GOOS == "windows" {
		if owner, others, err := log.DirAccess(dir); err == nil && len(others) == 0 {
			fmt.Fprintf(c.err, "note: the log folder is restricted to %s\n", owner)
			return
		}
	}
	c.noteKeyFiles()
}

// warnOpenFolder warns when the folder of a log being opened lets other
// accounts in, which on Windows means they can read its private keys.
func (c *cli) warnOpenFolder(dir string) {
	if _, others, err := log.DirAccess(dir); err == nil && len(others) > 0 {
		fmt.Fprintf(c.err, "warning: %s is open to %s, who can read the log's private key; restrict the folder to your account\n",
			dir, strings.Join(others, ", "))
	}
}
