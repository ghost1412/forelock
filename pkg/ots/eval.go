package ots

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Leaf is an attestation together with the message the hash path from the
// file's digest delivers to it. For a Bitcoin attestation, Msg is what the
// proof claims is the merkle root of the attested block, in the byte order of
// the block header (the reverse of how explorers print it).
type Leaf struct {
	Attestation Attestation
	Msg         []byte
	// Path lists the operations from the digest to this attestation, for
	// display ("append 3f..", "sha256", ...).
	Path []string
}

// apply computes one operation on msg.
func apply(op Op, arg, msg []byte) ([]byte, error) {
	switch op {
	case OpSHA256:
		h := sha256.Sum256(msg)
		return h[:], nil
	case OpAppend:
		if len(msg)+len(arg) > MaxMsgLen {
			return nil, fmt.Errorf("message would exceed %d bytes", MaxMsgLen)
		}
		return append(bytes.Clone(msg), arg...), nil
	case OpPrepend:
		if len(msg)+len(arg) > MaxMsgLen {
			return nil, fmt.Errorf("message would exceed %d bytes", MaxMsgLen)
		}
		return append(bytes.Clone(arg), msg...), nil
	case OpHexlify:
		if len(msg) > MaxMsgLen/2 {
			return nil, fmt.Errorf("message too long to hexlify")
		}
		return []byte(hex.EncodeToString(msg)), nil
	}
	return nil, fmt.Errorf("operation %s is not implemented by this verifier", op)
}

// Leaves recomputes the hash path from msg (the digest the file is for) to
// every attestation. A branch that cannot be evaluated (an operation this
// package does not implement, or an oversized message) is dropped from the
// result and reported in problems; it is never treated as valid.
// Limits on evaluating a hostile timestamp: real ones have a few dozen
// operations and a handful of attestations.
const (
	MaxLeaves    = 4096
	MaxEvalSteps = 10000
)

func (t *Timestamp) Leaves(msg []byte) (leaves []Leaf, problems []error) {
	steps, truncated := 0, false
	var walk func(t *Timestamp, msg []byte, path []string)
	walk = func(t *Timestamp, msg []byte, path []string) {
		for _, a := range t.Attestations {
			if len(leaves) >= MaxLeaves {
				truncated = true
				return
			}
			leaves = append(leaves, Leaf{Attestation: a, Msg: msg, Path: append([]string(nil), path...)})
		}
		for _, s := range t.Steps {
			if steps++; steps > MaxEvalSteps || truncated {
				truncated = true
				return
			}
			next, err := apply(s.Op, s.Arg, msg)
			if err != nil {
				problems = append(problems, fmt.Errorf("a branch after %d step(s) was not evaluated: %w", len(path), err))
				continue
			}
			label := s.Op.String()
			if s.Op.binary() {
				label += " " + hex.EncodeToString(s.Arg)
			}
			walk(s.Next, next, append(path, label))
		}
	}
	walk(t, msg, nil)
	if truncated {
		problems = append(problems, fmt.Errorf("evaluation stopped after %d operations or %d attestations: the file is far larger than a real timestamp", MaxEvalSteps, MaxLeaves))
	}
	return leaves, problems
}

// CheckDigest verifies that the file stamps exactly digest (a SHA-256
// digest). Files made with another hash function are refused: Forelock only
// stamps SHA-256.
func (f *File) CheckDigest(digest []byte) error {
	if f.HashOp != OpSHA256 {
		return fmt.Errorf("%w: the file's hash function is %s, not sha256", ErrDigestMismatch, f.HashOp)
	}
	if !bytes.Equal(f.Digest, digest) {
		return fmt.Errorf("%w: file has %x, expected %x", ErrDigestMismatch, f.Digest, digest)
	}
	return nil
}

// Leaves is shorthand for f.Timestamp.Leaves(f.Digest).
func (f *File) Leaves() ([]Leaf, []error) { return f.Timestamp.Leaves(f.Digest) }
