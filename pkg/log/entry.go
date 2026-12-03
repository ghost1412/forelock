// Package log implements the Forelock transparency log: a durable,
// append-only, file-backed Merkle tree of artifact digests whose state is
// periodically committed by ML-DSA-65 signed checkpoints.
package log

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ghost1412/forelock/pkg/hashing"
	"github.com/ghost1412/forelock/pkg/merkle"
)

// Entry types.
const (
	// TypeFile is an arbitrary file; the entry holds its digests.
	TypeFile = "file"
	// TypeDetachedSignature is a detached signature (RSA, ECDSA, PGP, ...).
	// The entry holds the digests of the signature file and, in SignedData,
	// of the data it signs.
	TypeDetachedSignature = "detached-signature"
	// TypeGitCommit is a git commit; the entry holds the digests of the raw
	// commit object (including any embedded signature).
	TypeGitCommit = "git-commit"
)

// Limits on user-supplied entry fields.
const (
	MaxLabelBytes     = 256
	MaxMetadataItems  = 32
	MaxMetadataKey    = 64
	MaxMetadataValue  = 1024
	entryCanonicalTag = "forelock-entry-v1"
)

var (
	typeRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	metaKeyRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
)

// Artifact describes the content of one hashed object. The content itself is
// never part of the log.
type Artifact struct {
	Digests hashing.Digests `json:"digests"`
	Size    int64           `json:"size"`
}

func (a Artifact) validate(what string) error {
	if err := a.Digests.Validate(); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if a.Size < 0 {
		return fmt.Errorf("%s: size must not be negative", what)
	}
	return nil
}

// Entry is one log record: the digests of an artifact plus small metadata.
type Entry struct {
	Type string `json:"type"`
	// Label is an optional human-readable note (for example a file name).
	Label string `json:"label,omitempty"`
	// Artifact is the primary object: the file, the signature file, or the
	// raw git commit object, depending on Type.
	Artifact
	// SignedData is the data covered by a detached signature. It is present
	// if and only if Type is TypeDetachedSignature.
	SignedData *Artifact `json:"signed_data,omitempty"`
	// Metadata holds additional key/value pairs (keys: lowercase letters,
	// digits, '_', '.', '-').
	Metadata map[string]string `json:"metadata,omitempty"`
}

// Validate checks that the entry is well-formed and can be canonically
// serialized.
func (e Entry) Validate() error {
	if !typeRE.MatchString(e.Type) {
		return fmt.Errorf("invalid entry type %q", e.Type)
	}
	if err := e.Artifact.validate("artifact"); err != nil {
		return err
	}
	switch {
	case e.Type == TypeDetachedSignature && e.SignedData == nil:
		return fmt.Errorf("%s entry requires signed_data", TypeDetachedSignature)
	case e.Type != TypeDetachedSignature && e.SignedData != nil:
		return fmt.Errorf("signed_data is only allowed for %s entries", TypeDetachedSignature)
	case e.SignedData != nil:
		if err := e.SignedData.validate("signed_data"); err != nil {
			return err
		}
	}
	if err := checkText("label", e.Label, MaxLabelBytes); err != nil {
		return err
	}
	if len(e.Metadata) > MaxMetadataItems {
		return fmt.Errorf("too many metadata items (max %d)", MaxMetadataItems)
	}
	for k, v := range e.Metadata {
		if !metaKeyRE.MatchString(k) {
			return fmt.Errorf("invalid metadata key %q", k)
		}
		if err := checkText("metadata "+k, v, MaxMetadataValue); err != nil {
			return err
		}
	}
	return nil
}

// checkText requires valid UTF-8 without control characters, so a value can
// never contain the newline that separates canonical lines.
func checkText(what, s string, max int) error {
	if len(s) > max {
		return fmt.Errorf("%s is longer than %d bytes", what, max)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s is not valid UTF-8", what)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains a control character", what)
		}
	}
	return nil
}

// Canonical returns the exact bytes that are hashed into the Merkle tree
// (docs/proof-format.md, "Entry canonical form"): a fixed header line followed
// by one "name: value" line per field, in a fixed order, with metadata sorted
// by key. Every line ends in "\n".
func (e Entry) Canonical() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	var b strings.Builder
	line := func(name, value string) {
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(value)
		b.WriteByte('\n')
	}
	b.WriteString(entryCanonicalTag + "\n")
	line("type", e.Type)
	if e.Label != "" {
		line("label", e.Label)
	}
	line("size", strconv.FormatInt(e.Size, 10))
	line("sha256", e.Digests.SHA256)
	line("sha3-256", e.Digests.SHA3256)
	if e.SignedData != nil {
		line("signed-data-size", strconv.FormatInt(e.SignedData.Size, 10))
		line("signed-data-sha256", e.SignedData.Digests.SHA256)
		line("signed-data-sha3-256", e.SignedData.Digests.SHA3256)
	}
	keys := make([]string, 0, len(e.Metadata))
	for k := range e.Metadata {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		line("meta."+k, e.Metadata[k])
	}
	return []byte(b.String()), nil
}

// LeafHash returns the Merkle leaf hash of the entry's canonical form.
func (e Entry) LeafHash() (merkle.Hash, error) {
	c, err := e.Canonical()
	if err != nil {
		return merkle.Hash{}, err
	}
	return merkle.LeafHash(c), nil
}
