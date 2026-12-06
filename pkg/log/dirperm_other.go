//go:build !windows

package log

// restrictDir does nothing: key files are protected by their mode (0600).
func restrictDir(dir string) error { return nil }

// DirAccess reports who can use the folder besides its owner. Off Windows the
// answer is always nobody: the key files carry their own mode.
func DirAccess(dir string) (owner string, others []string, err error) { return "", nil, nil }
