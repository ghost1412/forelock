package main

import (
	"fmt"
	"runtime"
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
