package log

import (
	"errors"
	"fmt"
	"os"

	"github.com/ghost1412/forelock/internal/dirlock"
)

// FileLock is held while a log directory is open for writing. It stays on disk;
// only the operating system lock on it matters.
const FileLock = dirlock.File

// ErrLocked means another process (or another Log in this process) is writing
// to the log directory.
var ErrLocked = dirlock.ErrLocked

// lockDir takes the exclusive writer lock of dir.
func lockDir(dir string) (*os.File, error) {
	f, err := dirlock.Lock(dir)
	if errors.Is(err, ErrLocked) {
		err = fmt.Errorf("%w (to anchor while a server runs, use --server)", err)
	}
	return f, err
}
