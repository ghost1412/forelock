// Package dirlock takes an exclusive lock on a Forelock folder (a log or a
// witness), so only one process writes to it at a time.
package dirlock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// File is the name of the lock file inside the folder. It stays on disk; only
// the operating system lock on it matters.
const File = "lock"

// ErrLocked means another process (or another holder in this process) has the
// folder.
var ErrLocked = errors.New("another forelock process has this folder open")

// Lock takes the exclusive lock of dir without waiting. Closing the returned
// file releases it, and so does the end of the process. The lock is advisory:
// it stops other Forelock processes, not a program that edits the files.
func Lock(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, File), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", f.Name(), err)
	}
	return f, nil
}
