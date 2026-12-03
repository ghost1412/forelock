package log

import "github.com/ghost1412/forelock/pkg/merkle"

// The types below are the JSON wire format shared by the log server and its
// clients (see docs/proof-format.md, "HTTP API").

// KeyInfo identifies the key a log signs checkpoints with.
type KeyInfo struct {
	// Fingerprint is the lowercase hex SHA-256 of the public key bytes.
	Fingerprint string `json:"key_fingerprint"`
	// PublicKey is the raw ML-DSA-65 public key (base64 in JSON).
	PublicKey []byte `json:"public_key"`
	// SLHFingerprint and SLHPublicKey are set only if the log also signs
	// checkpoints with SLH-DSA-SHAKE-128s (dual mode).
	SLHFingerprint string `json:"slh_key_fingerprint,omitempty"`
	SLHPublicKey   []byte `json:"slh_public_key,omitempty"`
}

// Receipt proves that the entry at Index is included in the tree committed
// to by the accompanying checkpoint.
type Receipt struct {
	Index          uint64        `json:"index"`
	InclusionProof []merkle.Hash `json:"inclusion_proof"`
}

// Result is returned when entries are appended or a proof is requested: one
// signed checkpoint and a receipt for every entry, all relative to it.
type Result struct {
	KeyInfo
	Checkpoint SignedCheckpoint `json:"checkpoint"`
	Receipts   []Receipt        `json:"receipts"`
}

// CheckpointResponse is the body of GET /v1/checkpoint.
type CheckpointResponse struct {
	KeyInfo
	Checkpoint SignedCheckpoint `json:"checkpoint"`
}

// ConsistencyResponse is the body of GET /v1/consistency.
type ConsistencyResponse struct {
	Old   uint64        `json:"old"`
	New   uint64        `json:"new"`
	Proof []merkle.Hash `json:"proof"`
}

// SubmitRequest is the body of POST /v1/entries.
type SubmitRequest struct {
	Entries []Entry `json:"entries"`
}
