package log

import (
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

// CheckpointContext is the ML-DSA context string under which checkpoints are
// signed. It separates checkpoint signatures from any other use of the key.
const CheckpointContext = "forelock-checkpoint-v1"

const (
	checkpointTag   = "forelock-checkpoint-v1"
	timestampLayout = "2006-01-02T15:04:05Z"
)

var originRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

// Checkpoint is the unsigned statement a log makes about its state.
type Checkpoint struct {
	Origin    string      `json:"origin"`
	TreeSize  uint64      `json:"tree_size"`
	RootHash  merkle.Hash `json:"root_hash"`
	Timestamp time.Time   `json:"timestamp"`
}

// Validate checks the fields that Canonical depends on.
func (c Checkpoint) Validate() error {
	if !originRE.MatchString(c.Origin) {
		return fmt.Errorf("invalid origin %q", c.Origin)
	}
	if c.Timestamp.IsZero() || c.Timestamp.Nanosecond() != 0 {
		return fmt.Errorf("timestamp must be set and have whole-second precision")
	}
	if y := c.Timestamp.UTC().Year(); y < 1970 || y > 9999 {
		return fmt.Errorf("timestamp year %d out of range", y)
	}
	return nil
}

// Canonical returns the exact bytes that are signed
// (docs/proof-format.md, "Checkpoint canonical form"):
//
//	forelock-checkpoint-v1\n
//	<origin>\n
//	<tree_size in decimal>\n
//	<root_hash in lowercase hex>\n
//	<timestamp as UTC YYYY-MM-DDTHH:MM:SSZ>\n
func (c Checkpoint) Canonical() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	s := checkpointTag + "\n" +
		c.Origin + "\n" +
		strconv.FormatUint(c.TreeSize, 10) + "\n" +
		c.RootHash.String() + "\n" +
		c.Timestamp.UTC().Format(timestampLayout) + "\n"
	return []byte(s), nil
}

// SignedCheckpoint is a checkpoint with the log's ML-DSA-65 signature over
// its canonical form.
type SignedCheckpoint struct {
	Checkpoint
	Signature []byte `json:"signature"`
}

// SignCheckpoint signs c with sk.
func SignCheckpoint(sk *pqsig.PrivateKey, c Checkpoint) (SignedCheckpoint, error) {
	msg, err := c.Canonical()
	if err != nil {
		return SignedCheckpoint{}, err
	}
	sig, err := sk.Sign(msg, []byte(CheckpointContext))
	if err != nil {
		return SignedCheckpoint{}, err
	}
	return SignedCheckpoint{Checkpoint: c, Signature: sig}, nil
}

// Verify checks the checkpoint's signature against pk.
func (s SignedCheckpoint) Verify(pk *pqsig.PublicKey) error {
	msg, err := s.Canonical()
	if err != nil {
		return err
	}
	if !pk.Verify(msg, []byte(CheckpointContext), s.Signature) {
		return fmt.Errorf("checkpoint signature is invalid")
	}
	return nil
}
