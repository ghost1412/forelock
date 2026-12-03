// Package anchor turns artifacts (files, detached signatures, git commits)
// into log entries, submits them to a log, and returns verified proof
// bundles. Only digests and small metadata ever leave the caller's machine.
package anchor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/ghost1412/forelock/pkg/hashing"
	"github.com/ghost1412/forelock/pkg/log"
)

func artifactOf(path string) (log.Artifact, error) {
	st, err := os.Stat(path)
	if err != nil {
		return log.Artifact{}, err
	}
	if !st.Mode().IsRegular() {
		return log.Artifact{}, fmt.Errorf("%s is not a regular file", path)
	}
	d, n, err := hashing.SumFile(path)
	if err != nil {
		return log.Artifact{}, err
	}
	return log.Artifact{Digests: d, Size: n}, nil
}

// FileEntry hashes the file at path into a TypeFile entry. The label, if not
// empty, is stored in the log; the file name is never stored implicitly.
func FileEntry(path, label string) (log.Entry, error) {
	a, err := artifactOf(path)
	if err != nil {
		return log.Entry{}, err
	}
	return log.Entry{Type: log.TypeFile, Label: label, Artifact: a}, nil
}

// SignatureEntry builds a TypeDetachedSignature entry that binds the
// signature file at sigPath to the data file it signs. Both are hashed; the
// signature scheme (RSA, ECDSA, PGP, ...) is irrelevant because the signature
// is treated as opaque bytes.
func SignatureEntry(sigPath, dataPath, label string) (log.Entry, error) {
	sig, err := artifactOf(sigPath)
	if err != nil {
		return log.Entry{}, err
	}
	data, err := artifactOf(dataPath)
	if err != nil {
		return log.Entry{}, err
	}
	return log.Entry{Type: log.TypeDetachedSignature, Label: label, Artifact: sig, SignedData: &data}, nil
}

// Metadata keys set on git commit entries.
const (
	MetaGitCommit = "git_commit"
	MetaGitSigned = "git_signed"
)

// GitCommitEntries returns one TypeGitCommit entry for every commit selected
// by revRange (anything `git rev-list` accepts, e.g. "v1.0..HEAD" or "HEAD"),
// oldest first. Each entry is the digest of the raw commit object, which
// includes the commit's signature when present.
func GitCommitEntries(ctx context.Context, repo, revRange, label string) ([]log.Entry, error) {
	if err := checkRev(revRange); err != nil {
		return nil, err
	}
	out, err := git(ctx, repo, "rev-list", "--reverse", "--end-of-options", revRange)
	if err != nil {
		return nil, err
	}
	hashes := strings.Fields(string(out))
	if len(hashes) == 0 {
		return nil, fmt.Errorf("no commits selected by %q", revRange)
	}
	entries := make([]log.Entry, len(hashes))
	for i, h := range hashes {
		if entries[i], err = commitEntry(ctx, repo, h, label); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// GitCommitEntry returns the entry for the single commit that rev resolves to.
func GitCommitEntry(ctx context.Context, repo, rev, label string) (log.Entry, error) {
	if err := checkRev(rev); err != nil {
		return log.Entry{}, err
	}
	out, err := git(ctx, repo, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return log.Entry{}, err
	}
	return commitEntry(ctx, repo, strings.TrimSpace(string(out)), label)
}

func commitEntry(ctx context.Context, repo, hash, label string) (log.Entry, error) {
	obj, err := git(ctx, repo, "cat-file", "commit", hash)
	if err != nil {
		return log.Entry{}, err
	}
	signed := "false"
	if commitIsSigned(obj) {
		signed = "true"
	}
	return log.Entry{
		Type:  log.TypeGitCommit,
		Label: label,
		Artifact: log.Artifact{
			Digests: hashing.SumBytes(obj),
			Size:    int64(len(obj)),
		},
		Metadata: map[string]string{MetaGitCommit: hash, MetaGitSigned: signed},
	}, nil
}

// commitIsSigned reports whether a raw commit object carries a gpgsig header
// (OpenPGP, X.509 or SSH signatures all use it).
func commitIsSigned(obj []byte) bool {
	headers, _, _ := bytes.Cut(obj, []byte("\n\n"))
	for _, line := range bytes.Split(headers, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("gpgsig ")) || bytes.HasPrefix(line, []byte("gpgsig-sha256 ")) {
			return true
		}
	}
	return false
}

// checkRev stops a revision argument from being parsed as a git option.
func checkRev(rev string) error {
	if rev == "" || strings.HasPrefix(rev, "-") {
		return fmt.Errorf("invalid revision %q", rev)
	}
	return nil
}

func git(ctx context.Context, repo string, args ...string) ([]byte, error) {
	if repo == "" {
		repo = "."
	}
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("git is required for commit anchoring but was not found in PATH")
		}
		return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}
