package ots

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Evidence is a statement about a Bitcoin block that the verifier obtained
// itself (from their own node, a header file, an explorer they chose). It is
// the only thing that can confirm a Bitcoin attestation.
type Evidence struct {
	// Height, if non-nil, restricts the evidence to attestations of that block
	// height. Without it only the merkle root is compared, and the height in
	// the proof is the proof's own, unchecked, claim.
	Height *uint64
	// MerkleRoot is the block's merkle root in header byte order.
	MerkleRoot [32]byte
	// Time is the block header's time; the zero value means unknown.
	Time time.Time
	// Source describes where the evidence came from, for reports.
	Source string
}

// Finding is the verdict for one attestation.
type Finding struct {
	Attestation Attestation
	Kind        Kind
	Path        []string
	// Msg is the message the hash path delivers to the attestation.
	Msg []byte
	// Confirmed is true only for a Bitcoin attestation whose merkle root
	// equals supplied Evidence.
	Confirmed   bool
	ConfirmedBy string
	// BlockTime is the time from the confirming evidence, if it had one.
	BlockTime time.Time
}

// ExpectedMerkleRoot returns the merkle root a Bitcoin attestation commits
// to, as explorers and bitcoin-cli print it (byte-reversed hex).
func (f Finding) ExpectedMerkleRoot() string { return InternalToDisplay(f.Msg) }

// Report is the result of checking a file.
type Report struct {
	Findings []Finding
	// Problems lists branches that could not be evaluated.
	Problems []error
	// Confirmed counts confirmed Bitcoin attestations.
	Confirmed int
}

// Earliest returns the earliest confirmed block time, if any confirmed
// attestation had one.
func (r *Report) Earliest() (time.Time, bool) {
	var best time.Time
	for _, f := range r.Findings {
		if f.Confirmed && !f.BlockTime.IsZero() && (best.IsZero() || f.BlockTime.Before(best)) {
			best = f.BlockTime
		}
	}
	return best, !best.IsZero()
}

// Check recomputes the hash path from digest to every attestation and
// compares each Bitcoin attestation with the supplied evidence. It returns
// ErrDigestMismatch if the file does not stamp digest. With no evidence, no
// attestation is ever confirmed.
func (f *File) Check(digest []byte, evidence []Evidence) (*Report, error) {
	if err := f.CheckDigest(digest); err != nil {
		return nil, err
	}
	leaves, problems := f.Leaves()
	rep := &Report{Problems: problems}
	for _, l := range leaves {
		fd := Finding{Attestation: l.Attestation, Kind: l.Attestation.Kind(), Path: l.Path, Msg: l.Msg}
		if fd.Kind == KindBitcoin && len(l.Msg) == 32 {
			for _, ev := range evidence {
				if ev.Height != nil && *ev.Height != l.Attestation.Height() {
					continue
				}
				if bytes.Equal(ev.MerkleRoot[:], l.Msg) {
					fd.Confirmed, fd.ConfirmedBy, fd.BlockTime = true, ev.Source, ev.Time
					rep.Confirmed++
					break
				}
			}
		}
		rep.Findings = append(rep.Findings, fd)
	}
	return rep, nil
}

// InternalToDisplay renders a hash in the reversed hex order Bitcoin tools
// print block hashes and merkle roots in.
func InternalToDisplay(b []byte) string {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return hex.EncodeToString(r)
}

// ParseMerkleRoot decodes a merkle root as printed by explorers and
// bitcoin-cli (64 hex digits, display order) into header byte order.
func ParseMerkleRoot(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return out, errors.New("a merkle root is 64 hex digits")
	}
	for i := range b {
		out[31-i] = b[i]
	}
	return out, nil
}

// Header is a Bitcoin block header (80 bytes).
type Header [80]byte

// ParseHeader decodes a header from 80 raw bytes or from hex text (as
// `bitcoin-cli getblockheader <hash> false` prints it).
func ParseHeader(data []byte) (Header, error) {
	var h Header
	if len(data) != 80 {
		d, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return h, errors.New("a block header is 80 raw bytes or 160 hex digits")
		}
		data = d
	}
	if len(data) != 80 {
		return h, fmt.Errorf("a block header is 80 bytes, got %d", len(data))
	}
	copy(h[:], data)
	return h, nil
}

// MerkleRoot returns the header's merkle root in header byte order.
func (h Header) MerkleRoot() [32]byte { return [32]byte(h[36:68]) }

// Time returns the header's timestamp (set by the miner; it is not a precise
// clock but is bounded by consensus rules relative to neighbouring blocks).
func (h Header) Time() time.Time {
	return time.Unix(int64(binary.LittleEndian.Uint32(h[68:72])), 0).UTC()
}

// Hash returns the block hash in display order (leading zeros first).
func (h Header) Hash() string {
	a := sha256.Sum256(h[:])
	b := sha256.Sum256(a[:])
	return InternalToDisplay(b[:])
}

// Evidence turns the header into evidence. It does not prove that the header
// is a real block of the Bitcoin chain, or which height it has: the verifier
// vouches for that by where they got it.
func (h Header) Evidence(source string) Evidence {
	return Evidence{MerkleRoot: h.MerkleRoot(), Time: h.Time(), Source: source}
}

// Explorer queries an Esplora-compatible block explorer API
// (GET /block-height/<h> and GET /block/<hash>). Using it makes the verifier
// trust that service for the block's merkle root and time; no explorer is
// built in as a default.
type Explorer struct {
	BaseURL string
	HTTP    *http.Client
}

const maxExplorerResponse = 1 << 16

// Evidence fetches the merkle root and time of the block at height.
func (e *Explorer) Evidence(ctx context.Context, height uint64) (Evidence, error) {
	base := strings.TrimRight(e.BaseURL, "/")
	if u, err := url.Parse(base); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Evidence{}, fmt.Errorf("explorer URL %q must be http(s)", e.BaseURL)
	}
	hashText, err := e.get(ctx, fmt.Sprintf("%s/block-height/%d", base, height))
	if err != nil {
		return Evidence{}, err
	}
	hash := strings.TrimSpace(string(hashText))
	if b, err := hex.DecodeString(hash); err != nil || len(b) != 32 {
		return Evidence{}, errors.New("explorer returned a malformed block hash")
	}
	body, err := e.get(ctx, fmt.Sprintf("%s/block/%s", base, hash))
	if err != nil {
		return Evidence{}, err
	}
	var blk struct {
		ID         string `json:"id"`
		Height     uint64 `json:"height"`
		Timestamp  int64  `json:"timestamp"`
		MerkleRoot string `json:"merkle_root"`
	}
	if err := json.Unmarshal(body, &blk); err != nil {
		return Evidence{}, fmt.Errorf("explorer returned malformed block JSON: %w", err)
	}
	if blk.ID != hash || blk.Height != height {
		return Evidence{}, errors.New("explorer's block answer does not match the request")
	}
	root, err := ParseMerkleRoot(blk.MerkleRoot)
	if err != nil {
		return Evidence{}, fmt.Errorf("explorer returned a malformed merkle root: %w", err)
	}
	return Evidence{Height: &height, MerkleRoot: root, Time: time.Unix(blk.Timestamp, 0).UTC(), Source: "block explorer " + base + " (trusted by you)"}, nil
}

func (e *Explorer) get(ctx context.Context, u string) ([]byte, error) {
	client := e.HTTP
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("explorer answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxExplorerResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxExplorerResponse {
		return nil, errors.New("explorer response too large")
	}
	return body, nil
}
