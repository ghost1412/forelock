package log

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// FileLock is held while a log directory is open for writing. It stays on disk;
// only the operating system lock on it matters.
const FileLock = "lock"

// ErrLocked means another process (or another Log in this process) is writing
// to the log directory.
var ErrLocked = errors.New("another forelock process has this log open (to anchor while a server runs, use --server)")

// lockDir takes the exclusive writer lock of dir. Closing the returned file
// releases it, and so does the end of the process.
func lockDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, FileLock), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", f.Name(), err)
	}
	return f, nil
}
