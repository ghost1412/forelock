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

// Context strings of dual-signed checkpoints (docs/proof-format.md, section
// 14). Each scheme has its own, and both differ from CheckpointContext, so a
// signature made for one purpose never verifies for another.
const (
	DualMLDSAContext = "forelock-checkpoint-v2/ml-dsa-65"
	DualSLHContext   = "forelock-checkpoint-v2/slh-dsa-shake-128s"
)

const (
	checkpointTag     = "forelock-checkpoint-v1"
	dualCheckpointTag = "forelock-checkpoint-v2"
	timestampLayout   = "2006-01-02T15:04:05Z"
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

// KeyBinding names the two public keys a dual-signed checkpoint was made
// under, by fingerprint (lowercase hex SHA-256 of the raw public key). It is
// part of the signed bytes, so neither signature can be replayed under a
// different key set.
type KeyBinding struct {
	MLDSA65     string `json:"ml_dsa_65"`
	SLHDSASHAKE string `json:"slh_dsa_shake_128s"`
}

var fingerprintRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Validate checks that both fingerprints are 64 lowercase hex digits.
func (k KeyBinding) Validate() error {
	if !fingerprintRE.MatchString(k.MLDSA65) {
		return fmt.Errorf("invalid ML-DSA-65 key fingerprint %q", k.MLDSA65)
	}
	if !fingerprintRE.MatchString(k.SLHDSASHAKE) {
		return fmt.Errorf("invalid SLH-DSA key fingerprint %q", k.SLHDSASHAKE)
	}
	return nil
}

// CanonicalDual returns the bytes both signatures of a dual-signed checkpoint
// cover (docs/proof-format.md, section 14):
//
//	forelock-checkpoint-v2\n
//	<origin>\n
//	<tree_size in decimal>\n
//	<root_hash in lowercase hex>\n
//	<timestamp as UTC YYYY-MM-DDTHH:MM:SSZ>\n
//	key-ml-dsa-65: <fingerprint>\n
//	key-slh-dsa-shake-128s: <fingerprint>\n
func (c Checkpoint) CanonicalDual(keys KeyBinding) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := keys.Validate(); err != nil {
		return nil, err
	}
	s := dualCheckpointTag + "\n" +
		c.Origin + "\n" +
		strconv.FormatUint(c.TreeSize, 10) + "\n" +
		c.RootHash.String() + "\n" +
		c.Timestamp.UTC().Format(timestampLayout) + "\n" +
		"key-ml-dsa-65: " + keys.MLDSA65 + "\n" +
		"key-slh-dsa-shake-128s: " + keys.SLHDSASHAKE + "\n"
	return []byte(s), nil
}

// SignedCheckpoint is a checkpoint with the log's ML-DSA-65 signature over
// its canonical form. A dual-signed checkpoint additionally carries the key
// binding and an SLH-DSA-SHAKE-128s signature; then Signature covers the
// dual canonical form (CanonicalDual) rather than the version 1 form.
type SignedCheckpoint struct {
	Checkpoint
	Signature []byte `json:"signature"`
	// KeyBinding is set only on dual-signed checkpoints.
	KeyBinding *KeyBinding `json:"key_binding,omitempty"`
	// SLHSignature is the SLH-DSA signature of CanonicalDual; it requires
	// KeyBinding.
	SLHSignature []byte `json:"slh_signature,omitempty"`
}

// IsDual reports whether the checkpoint was made in dual mode, that is,
// whether its signature binds both public keys.
func (s SignedCheckpoint) IsDual() bool { return s.KeyBinding != nil }

// Canonical returns the bytes the checkpoint's ML-DSA signature covers: the
// version 1 form, or the dual form if the checkpoint carries a key binding.
// (Checkpoint.Canonical always returns the version 1 form.)
func (s SignedCheckpoint) Canonical() ([]byte, error) {
	if s.KeyBinding != nil {
		return s.Checkpoint.CanonicalDual(*s.KeyBinding)
	}
	return s.Checkpoint.Canonical()
}

// checkShape rejects combinations that can never be produced by a log.
func (s SignedCheckpoint) checkShape() error {
	if s.KeyBinding == nil && len(s.SLHSignature) != 0 {
		return fmt.Errorf("checkpoint has an SLH-DSA signature but no key binding")
	}
	if s.KeyBinding != nil {
		return s.KeyBinding.Validate()
	}
	return nil
}

// SignCheckpoint signs c with sk (single-signature, version 1 form).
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

// SignCheckpointDual signs c with both keys over the dual canonical form,
// which names both public key fingerprints. Both signatures are verified
// before they are returned, so a corrupted key file cannot produce a
// checkpoint that is stored but does not verify.
func SignCheckpointDual(sk *pqsig.PrivateKey, slh *pqsig.SLHPrivateKey, c Checkpoint) (SignedCheckpoint, error) {
	keys := KeyBinding{MLDSA65: sk.Public().Fingerprint(), SLHDSASHAKE: slh.Public().Fingerprint()}
	msg, err := c.CanonicalDual(keys)
	if err != nil {
		return SignedCheckpoint{}, err
	}
	sig, err := sk.Sign(msg, []byte(DualMLDSAContext))
	if err != nil {
		return SignedCheckpoint{}, err
	}
	slhSig, err := slh.Sign(msg, []byte(DualSLHContext))
	if err != nil {
		return SignedCheckpoint{}, err
	}
	out := SignedCheckpoint{Checkpoint: c, Signature: sig, KeyBinding: &keys, SLHSignature: slhSig}
	if err := out.Verify(sk.Public()); err != nil {
		return SignedCheckpoint{}, fmt.Errorf("self-check of the ML-DSA signature failed: %w", err)
	}
	if err := out.VerifySLH(slh.Public()); err != nil {
		return SignedCheckpoint{}, fmt.Errorf("self-check of the SLH-DSA signature failed: %w", err)
	}
	return out, nil
}

// Verify checks the checkpoint's ML-DSA signature against pk. For a
// dual-signed checkpoint the signature covers the dual canonical form, and
// pk must be the key the binding names. The SLH-DSA signature, if any, is
// not examined: see VerifySLH.
func (s SignedCheckpoint) Verify(pk *pqsig.PublicKey) error {
	if err := s.checkShape(); err != nil {
		return err
	}
	msg, err := s.Canonical()
	if err != nil {
		return err
	}
	ctx := CheckpointContext
	if s.KeyBinding != nil {
		if got := pk.Fingerprint(); got != s.KeyBinding.MLDSA65 {
			return fmt.Errorf("checkpoint binds ML-DSA key %s, not %s", s.KeyBinding.MLDSA65, got)
		}
		ctx = DualMLDSAContext
	}
	if !pk.Verify(msg, []byte(ctx), s.Signature) {
		return fmt.Errorf("checkpoint signature is invalid")
	}
	return nil
}

// VerifySLH checks the checkpoint's SLH-DSA signature against pk. It fails
// for a checkpoint that is not dual-signed, that has no SLH-DSA signature, or
// whose binding names a different SLH-DSA key.
func (s SignedCheckpoint) VerifySLH(pk *pqsig.SLHPublicKey) error {
	if err := s.checkShape(); err != nil {
		return err
	}
	if s.KeyBinding == nil {
		return fmt.Errorf("checkpoint is not dual-signed")
	}
	if len(s.SLHSignature) == 0 {
		return fmt.Errorf("checkpoint has no SLH-DSA signature")
	}
	if got := pk.Fingerprint(); got != s.KeyBinding.SLHDSASHAKE {
		return fmt.Errorf("checkpoint binds SLH-DSA key %s, not %s", s.KeyBinding.SLHDSASHAKE, got)
	}
	msg, err := s.Canonical()
	if err != nil {
		return err
	}
	if !pk.Verify(msg, []byte(DualSLHContext), s.SLHSignature) {
		return fmt.Errorf("checkpoint SLH-DSA signature is invalid")
	}
	return nil
}
