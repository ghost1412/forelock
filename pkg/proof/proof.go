// Package proof defines the self-contained ".qproof" evidence bundle and its
// fully offline verification.
//
// A bundle carries everything needed to check, without contacting any server,
// that an artifact's digests were recorded in a log: the entry, its position
// in the Merkle tree, the inclusion proof, and the log's ML-DSA-65 signed
// checkpoint. The artifact itself must be supplied again at verification time
// so its digests can be recomputed.
//
// Version 2 bundles additionally carry witness cosignatures of the
// checkpoint. Verification can then require a quorum of trusted witnesses,
// which removes the need to trust the log operator alone. Version 1 bundles
// remain valid and verifiable; they simply carry no cosignatures.
//
// Version 3 bundles carry a dual-signed checkpoint: an ML-DSA-65 signature
// and an SLH-DSA-SHAKE-128s signature over the same bytes, which name both
// public keys. A version 3 bundle may also carry cosignatures. Version 3 is
// used only when the checkpoint is dual-signed.
package proof

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ghost1412/forelock/internal/readcap"
	"os"
	"strings"
	"time"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
	"github.com/ghost1412/forelock/pkg/witness"
)

// Bundle identification.
const (
	Format = "forelock-proof"
	// Version1 bundles carry no cosignatures; Version2 bundles may.
	Version1 = 1
	Version2 = 2
	// Version3 bundles carry a dual-signed checkpoint (and optionally
	// cosignatures).
	Version3 = 3
	// Version is the version of a freshly built bundle without witnesses.
	// Bundles are only upgraded to Version2 when cosignatures are attached,
	// so evidence without witnesses stays readable by Phase 1 verifiers.
	Version = Version1
)

// Verification failures. They are wrapped with details; test with errors.Is.
var (
	ErrFormat           = errors.New("malformed proof bundle")
	ErrArtifactMismatch = errors.New("artifact does not match the proof")
	ErrInclusion        = errors.New("inclusion proof does not match the checkpoint")
	ErrSignature        = errors.New("checkpoint signature is invalid")
	ErrKeyMismatch      = errors.New("proof was not issued by the trusted log key")
	ErrNoKey            = errors.New("no log public key available: pass the log's public key with --pubkey")
	ErrQuorum           = errors.New("witness quorum not met")
	ErrQuorumConfig     = errors.New("impossible witness quorum")
	// ErrNotDualSigned is returned when both signatures are required but the
	// proof carries only an ML-DSA-65 signature.
	ErrNotDualSigned = errors.New("proof carries no SLH-DSA signature (checkpoint is single-signed)")
	// ErrBothNotPinned is returned when both signatures are required but a
	// key was not supplied out of band.
	ErrBothNotPinned = errors.New("both signatures required but a key is not pinned: pass --pubkey and --pubkey-slh")
	// ErrSLHKeyMismatch is returned when the supplied SLH-DSA key is not the
	// one the proof names.
	ErrSLHKeyMismatch = errors.New("proof was not issued by the trusted SLH-DSA key")
	// ErrSLHSignature is returned when the SLH-DSA signature is invalid.
	ErrSLHSignature = errors.New("checkpoint SLH-DSA signature is invalid")
)

// LogKey identifies the log key that signed the checkpoint.
type LogKey struct {
	// Fingerprint is the lowercase hex SHA-256 of the raw public key.
	Fingerprint string `json:"fingerprint"`
	// PublicKey optionally embeds the raw public key (base64 in JSON).
	// Embedded keys are a convenience only: they are as forgeable as the
	// rest of the bundle and must not be trusted on their own.
	PublicKey []byte `json:"public_key,omitempty"`
}

// Bundle is the content of a .qproof file.
type Bundle struct {
	Format         string               `json:"format"`
	Version        int                  `json:"version"`
	Entry          log.Entry            `json:"entry"`
	LeafIndex      uint64               `json:"leaf_index"`
	InclusionProof []merkle.Hash        `json:"inclusion_proof"`
	Checkpoint     log.SignedCheckpoint `json:"checkpoint"`
	LogKey         LogKey               `json:"log_key"`
	// Cosignatures are witness cosignatures of Checkpoint (versions 2 and 3).
	Cosignatures []witness.Cosignature `json:"cosignatures,omitempty"`
	// SLHLogKey identifies the SLH-DSA key of a dual-signed checkpoint
	// (version 3 only, and then required).
	SLHLogKey *LogKey `json:"slh_log_key,omitempty"`
}

// AttachCosignatures adds witness cosignatures to the bundle and upgrades a
// version 1 bundle to version 2 (a version 3 bundle stays version 3).
// Nothing is verified here: the cosignatures are checked against trusted
// witness keys by Verify.
func (b *Bundle) AttachCosignatures(cs []witness.Cosignature) {
	if len(cs) == 0 {
		return
	}
	b.Cosignatures = append([]witness.Cosignature(nil), cs...)
	if b.Version < Version2 {
		b.Version = Version2
	}
}

// Rebase moves the bundle onto another checkpoint of the same log, with the
// inclusion proof relative to it. The version follows the checkpoint: it
// becomes 3 if cp is dual-signed (slhPublicKey, if it hashes to the bound
// SLH-DSA fingerprint, is embedded when the bundle embeds the ML-DSA key),
// and otherwise 1 or 2 depending on cosignatures.
func (b *Bundle) Rebase(cp log.SignedCheckpoint, inclusion []merkle.Hash, slhPublicKey []byte) {
	b.Checkpoint, b.InclusionProof = cp, inclusion
	b.SLHLogKey = nil
	switch {
	case cp.IsDual():
		b.Version = Version3
		b.SLHLogKey = &LogKey{Fingerprint: cp.KeyBinding.SLHDSASHAKE}
		if len(b.LogKey.PublicKey) != 0 && pqsig.Fingerprint(slhPublicKey) == cp.KeyBinding.SLHDSASHAKE {
			b.SLHLogKey.PublicKey = slhPublicKey
		}
	case len(b.Cosignatures) != 0:
		b.Version = Version2
	default:
		b.Version = Version1
	}
}

// New builds the bundle for entry from receipt number i of res.
func New(entry log.Entry, res *log.Result, i int, embedKey bool) (*Bundle, error) {
	if i < 0 || i >= len(res.Receipts) {
		return nil, fmt.Errorf("receipt %d not present (have %d)", i, len(res.Receipts))
	}
	r := res.Receipts[i]
	b := &Bundle{
		Format:         Format,
		Version:        Version,
		Entry:          entry,
		LeafIndex:      r.Index,
		InclusionProof: r.InclusionProof,
		Checkpoint:     res.Checkpoint,
		LogKey:         LogKey{Fingerprint: res.Fingerprint},
	}
	if b.InclusionProof == nil {
		b.InclusionProof = []merkle.Hash{}
	}
	if embedKey {
		b.LogKey.PublicKey = res.PublicKey
	}
	if cp := res.Checkpoint; cp.IsDual() {
		b.Version = Version3
		b.SLHLogKey = &LogKey{Fingerprint: cp.KeyBinding.SLHDSASHAKE}
		if embedKey && pqsig.Fingerprint(res.SLHPublicKey) == cp.KeyBinding.SLHDSASHAKE {
			b.SLHLogKey.PublicKey = res.SLHPublicKey
		}
	}
	return b, nil
}

// Marshal returns the indented JSON form of the bundle.
func (b *Bundle) Marshal() ([]byte, error) {
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Parse decodes a bundle strictly: unknown fields, trailing data and
// unsupported versions are rejected.
func Parse(data []byte) (*Bundle, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var b Bundle
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrFormat)
	}
	if b.Format != Format {
		return nil, fmt.Errorf("%w: format is %q, want %q", ErrFormat, b.Format, Format)
	}
	if err := b.checkVersion(); err != nil {
		return nil, err
	}
	return &b, nil
}

// checkVersion enforces which fields each bundle version may and must carry.
func (b *Bundle) checkVersion() error {
	dualFields := b.SLHLogKey != nil || b.Checkpoint.KeyBinding != nil || len(b.Checkpoint.SLHSignature) != 0
	switch b.Version {
	case Version1:
		if len(b.Cosignatures) != 0 {
			return fmt.Errorf("%w: version 1 bundles cannot carry cosignatures", ErrFormat)
		}
		if dualFields {
			return fmt.Errorf("%w: version 1 bundles cannot carry an SLH-DSA signature", ErrFormat)
		}
	case Version2:
		if dualFields {
			return fmt.Errorf("%w: version 2 bundles cannot carry an SLH-DSA signature", ErrFormat)
		}
	case Version3:
		return b.checkDualFields()
	default:
		return fmt.Errorf("%w: unsupported version %d", ErrFormat, b.Version)
	}
	return nil
}

// checkDualFields checks the shape of a version 3 bundle: the second
// signature, the key binding and the second key's fingerprint must all be
// present and agree with each other and with log_key.
func (b *Bundle) checkDualFields() error {
	cp := b.Checkpoint
	switch {
	case cp.KeyBinding == nil:
		return fmt.Errorf("%w: version 3 bundles need checkpoint.key_binding", ErrFormat)
	case len(cp.SLHSignature) != pqsig.SLHSignatureSize:
		return fmt.Errorf("%w: version 3 bundles need a %d-byte checkpoint.slh_signature (have %d)", ErrFormat, pqsig.SLHSignatureSize, len(cp.SLHSignature))
	case b.SLHLogKey == nil:
		return fmt.Errorf("%w: version 3 bundles need slh_log_key", ErrFormat)
	}
	if err := cp.KeyBinding.Validate(); err != nil {
		return fmt.Errorf("%w: key_binding: %v", ErrFormat, err)
	}
	if strings.ToLower(b.LogKey.Fingerprint) != cp.KeyBinding.MLDSA65 {
		return fmt.Errorf("%w: log_key.fingerprint is not the ML-DSA key named in key_binding", ErrFormat)
	}
	if strings.ToLower(b.SLHLogKey.Fingerprint) != cp.KeyBinding.SLHDSASHAKE {
		return fmt.Errorf("%w: slh_log_key.fingerprint is not the SLH-DSA key named in key_binding", ErrFormat)
	}
	if k := b.SLHLogKey.PublicKey; len(k) != 0 {
		if len(k) != pqsig.SLHPublicKeySize || pqsig.Fingerprint(k) != cp.KeyBinding.SLHDSASHAKE {
			return fmt.Errorf("%w: embedded SLH-DSA public key does not match the stated fingerprint", ErrFormat)
		}
	}
	return nil
}

// Expect describes the artifact the verifier holds. Every field set must
// match the bundle's entry exactly.
type Expect struct {
	// Type, if non-empty, must equal the entry type.
	Type string
	// Artifact must equal the entry's primary artifact (both digests and size).
	Artifact log.Artifact
	// SignedData must equal the entry's signed data; nil requires the entry to
	// have none.
	SignedData *log.Artifact
	// Metadata lists key/value pairs the entry's metadata must contain.
	Metadata map[string]string
}

// Options configures Verify.
type Options struct {
	// TrustedKey is the log public key obtained out of band. If nil, only the
	// key embedded in the bundle is available, and the result is flagged as
	// not independently trusted.
	TrustedKey *pqsig.PublicKey
	// WitnessKeys are the trusted witness public keys, obtained out of band.
	// Quorum of them must have validly cosigned the checkpoint.
	WitnessKeys []*pqsig.PublicKey
	// Quorum is the number K of distinct trusted witnesses that must have
	// cosigned. Zero means witnesses are not required: cosignatures are then
	// not evaluated at all and the result is flagged as not witnessed.
	Quorum int
	// TrustedSLHKey is the log's SLH-DSA public key obtained out of band. If
	// the proof carries a second signature and this key is set, the key must
	// match the proof and the signature must verify under it.
	TrustedSLHKey *pqsig.SLHPublicKey
	// RequireBoth fails verification unless the proof carries both
	// signatures and both verify under pinned keys (TrustedKey and
	// TrustedSLHKey are then both mandatory).
	RequireBoth bool
}

// Result describes a successfully verified bundle.
type Result struct {
	Entry       log.Entry
	LeafIndex   uint64
	Checkpoint  log.SignedCheckpoint
	Fingerprint string
	// KeyTrusted is true when the checkpoint was verified with a key supplied
	// by the caller, false when only the bundle's embedded key was used.
	KeyTrusted bool
	// WitnessQuorum is the quorum that was required (0: none).
	WitnessQuorum int
	// Witnesses lists the distinct trusted witnesses whose cosignature
	// verified; it is only filled when a quorum was required.
	Witnesses []witness.Valid
	// WitnessedBy is the time by which Quorum distinct trusted witnesses had
	// observed the checkpoint (the Quorum-th earliest observation). It is
	// zero when no quorum was required.
	WitnessedBy time.Time
	// WitnessNotes lists cosignatures that were ignored and why.
	WitnessNotes []string

	// Dual is true when the proof carries a second (SLH-DSA) signature.
	Dual bool
	// SLHVerified is true when that signature was verified. SLHKeyTrusted
	// says whether it was with a pinned key (true) or only with the key
	// embedded in the bundle (false). If Dual but not SLHVerified, no key was
	// available and the signature was not checked.
	SLHVerified   bool
	SLHKeyTrusted bool
	// SLHFingerprint is the SLH-DSA key the proof names (Dual only).
	SLHFingerprint string
}

// Verify checks the bundle completely offline:
//
//  1. the entry matches the artifact the caller holds (both digests);
//  2. the entry's leaf hash is included, at the claimed index, in the tree
//     whose root the checkpoint states;
//  3. the checkpoint carries a valid ML-DSA-65 signature from the log key,
//     which must be the trusted key if one is supplied;
//  4. if a quorum is required, at least Quorum distinct trusted witnesses
//     validly cosigned the checkpoint;
//  5. for a dual-signed (version 3) proof, the SLH-DSA signature verifies
//     under the pinned key if one is supplied, else under the embedded key;
//     with RequireBoth both signatures must verify under pinned keys.
func Verify(b *Bundle, want Expect, opts Options) (*Result, error) {
	if b.Format != Format {
		return nil, fmt.Errorf("%w: unsupported format", ErrFormat)
	}
	if err := b.checkVersion(); err != nil {
		return nil, err
	}
	dual := b.Version == Version3
	if opts.RequireBoth {
		if !dual {
			return nil, ErrNotDualSigned
		}
		if opts.TrustedKey == nil || opts.TrustedSLHKey == nil {
			return nil, ErrBothNotPinned
		}
	}
	if opts.Quorum < 0 {
		return nil, fmt.Errorf("%w: quorum must not be negative", ErrQuorumConfig)
	}
	if opts.Quorum > 0 {
		if n := witness.DistinctKeys(opts.WitnessKeys); opts.Quorum > n {
			return nil, fmt.Errorf("%w: quorum %d exceeds the %d distinct trusted witness key(s)", ErrQuorumConfig, opts.Quorum, n)
		}
	}
	if err := b.Entry.Validate(); err != nil {
		return nil, fmt.Errorf("%w: entry: %v", ErrFormat, err)
	}
	if err := matches(b.Entry, want); err != nil {
		return nil, err
	}

	leaf, err := b.Entry.LeafHash()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	cp := b.Checkpoint
	if err := merkle.VerifyInclusion(leaf, b.LeafIndex, cp.TreeSize, b.InclusionProof, cp.RootHash); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInclusion, err)
	}

	pk, trusted, err := resolveKey(b.LogKey, opts.TrustedKey)
	if err != nil {
		return nil, err
	}
	if err := cp.Verify(pk); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}
	res := &Result{
		Entry:       b.Entry,
		LeafIndex:   b.LeafIndex,
		Checkpoint:  cp,
		Fingerprint: pk.Fingerprint(),
		KeyTrusted:  trusted,
	}
	if dual {
		if err := verifySLH(b, opts, res); err != nil {
			return nil, err
		}
	}
	if opts.Quorum > 0 {
		tally := witness.Count(cp.Checkpoint, b.Cosignatures, opts.WitnessKeys)
		res.WitnessQuorum = opts.Quorum
		res.Witnesses = tally.Valid
		res.WitnessNotes = tally.Ignored
		if len(tally.Valid) < opts.Quorum {
			return nil, fmt.Errorf("%w: %d of the required %d trusted witnesses cosigned this checkpoint (%d cosignature(s) in the proof)",
				ErrQuorum, len(tally.Valid), opts.Quorum, len(b.Cosignatures))
		}
		res.WitnessedBy, _ = tally.QuorumTime(opts.Quorum)
	}
	return res, nil
}

// verifySLH checks the second signature of a version 3 bundle and fills the
// dual fields of res.
func verifySLH(b *Bundle, opts Options, res *Result) error {
	claimed := strings.ToLower(b.SLHLogKey.Fingerprint)
	res.Dual, res.SLHFingerprint = true, claimed
	var pk *pqsig.SLHPublicKey
	switch {
	case opts.TrustedSLHKey != nil:
		if got := opts.TrustedSLHKey.Fingerprint(); got != claimed {
			return fmt.Errorf("%w: proof names key %s, trusted key is %s", ErrSLHKeyMismatch, claimed, got)
		}
		pk, res.SLHKeyTrusted = opts.TrustedSLHKey, true
	case len(b.SLHLogKey.PublicKey) != 0:
		var err error
		if pk, err = pqsig.ParseSLHPublicKey(b.SLHLogKey.PublicKey); err != nil {
			return fmt.Errorf("%w: embedded SLH-DSA public key: %v", ErrFormat, err)
		}
	default:
		return nil // present, but no key to check it with
	}
	if err := b.Checkpoint.VerifySLH(pk); err != nil {
		return fmt.Errorf("%w: %v", ErrSLHSignature, err)
	}
	res.SLHVerified = true
	return nil
}

func matches(e log.Entry, want Expect) error {
	if want.Type != "" && e.Type != want.Type {
		return fmt.Errorf("%w: proof is for a %q entry, not %q", ErrArtifactMismatch, e.Type, want.Type)
	}
	if e.Artifact != want.Artifact {
		return fmt.Errorf("%w: digests or size differ (the artifact was modified, or this proof belongs to another artifact)", ErrArtifactMismatch)
	}
	switch {
	case want.SignedData == nil && e.SignedData != nil:
		return fmt.Errorf("%w: proof covers a signature together with its data", ErrArtifactMismatch)
	case want.SignedData != nil && e.SignedData == nil:
		return fmt.Errorf("%w: proof does not cover signed data", ErrArtifactMismatch)
	case want.SignedData != nil && *e.SignedData != *want.SignedData:
		return fmt.Errorf("%w: the signed data differs from the data in the proof", ErrArtifactMismatch)
	}
	for k, v := range want.Metadata {
		if got, ok := e.Metadata[k]; !ok || got != v {
			return fmt.Errorf("%w: metadata %q differs", ErrArtifactMismatch, k)
		}
	}
	return nil
}

// resolveKey picks the key to verify the checkpoint with. A trusted key must
// match the fingerprint the bundle claims; otherwise the embedded key is used
// after checking that it hashes to the claimed fingerprint.
func resolveKey(k LogKey, trusted *pqsig.PublicKey) (*pqsig.PublicKey, bool, error) {
	claimed := strings.ToLower(k.Fingerprint)
	if len(k.PublicKey) != 0 && pqsig.Fingerprint(k.PublicKey) != claimed {
		return nil, false, fmt.Errorf("%w: embedded public key does not match the stated fingerprint", ErrFormat)
	}
	if trusted != nil {
		if got := trusted.Fingerprint(); got != claimed {
			return nil, false, fmt.Errorf("%w: proof names key %s, trusted key is %s", ErrKeyMismatch, claimed, got)
		}
		return trusted, true, nil
	}
	if len(k.PublicKey) == 0 {
		return nil, false, ErrNoKey
	}
	pk, err := pqsig.ParsePublicKey(k.PublicKey)
	if err != nil {
		return nil, false, fmt.Errorf("%w: embedded public key: %v", ErrFormat, err)
	}
	return pk, false, nil
}

// ExpectFromEntry returns the Expect that matches exactly the given entry.
func ExpectFromEntry(e log.Entry) Expect {
	return Expect{Type: e.Type, Artifact: e.Artifact, SignedData: e.SignedData, Metadata: e.Metadata}
}

// MaxFileSize bounds a .qproof file ReadFile accepts. A real proof is a few
// KiB; a witnessed one with many cosignatures is still far below this.
const MaxFileSize = 16 << 20

// ReadFile loads and parses a .qproof file.
func ReadFile(path string) (*Bundle, error) {
	data, err := readcap.File(path, MaxFileSize)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// WriteFile writes the bundle to path. Unless overwrite is set it refuses to
// replace an existing file, because a proof is evidence.
func WriteFile(path string, b *Bundle, overwrite bool) error {
	data, err := b.Marshal()
	if err != nil {
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists (use --force to overwrite)", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
