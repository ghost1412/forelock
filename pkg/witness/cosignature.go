// Package witness implements Forelock witnesses: independent parties that
// co-sign a log's checkpoints after checking that the log only ever appends.
//
// A witness holds its own ML-DSA-65 key and a small durable state: the latest
// checkpoint it cosigned. Asked to cosign a newer checkpoint it demands a
// consistency proof from that state, so it can never be shown two diverging
// histories of the same log. A cosignature is the witness's statement "I saw
// this tree (origin, size, root) at this time, and it extends everything I
// have cosigned before". See docs/witnesses.md and docs/proof-format.md.
package witness

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

// CosignContext is the ML-DSA context string under which cosignatures are
// signed. It differs from the checkpoint context, so a witness key can never
// be tricked into producing something that verifies as a log checkpoint.
const CosignContext = "forelock-cosignature-v1"

const (
	cosignTag       = "forelock-cosignature-v1"
	timestampLayout = "2006-01-02T15:04:05Z"
)

// Cosignature is one witness's signature over a checkpoint's tree head.
type Cosignature struct {
	// Witness is the fingerprint (lowercase hex SHA-256 of the raw public
	// key) of the witness key that made the signature. It is only a hint for
	// finding the right trusted key: it is not trusted by itself.
	Witness string `json:"witness"`
	// Timestamp is when the witness observed the checkpoint, by its own
	// clock, with whole-second precision.
	Timestamp time.Time `json:"timestamp"`
	// Signature is the ML-DSA-65 signature of CosignedBytes.
	Signature []byte `json:"signature"`
}

// CosignedBytes returns the exact bytes a witness signs
// (docs/proof-format.md, "Cosignature canonical form"):
//
//	forelock-cosignature-v1\n
//	<origin>\n
//	<tree_size in decimal>\n
//	<root_hash in lowercase hex>\n
//	<witness timestamp as UTC YYYY-MM-DDTHH:MM:SSZ>\n
//
// The log's own checkpoint timestamp and signature are deliberately not
// covered: the cosignature attests to the tree head and to the witness's
// time of observation.
func CosignedBytes(origin string, treeSize uint64, root merkle.Hash, observed time.Time) ([]byte, error) {
	// Reuse the checkpoint field validation (origin syntax, whole seconds).
	err := log.Checkpoint{Origin: origin, TreeSize: treeSize, RootHash: root, Timestamp: observed}.Validate()
	if err != nil {
		return nil, err
	}
	s := cosignTag + "\n" +
		origin + "\n" +
		strconv.FormatUint(treeSize, 10) + "\n" +
		root.String() + "\n" +
		observed.UTC().Format(timestampLayout) + "\n"
	return []byte(s), nil
}

// Sign makes sk's cosignature of cp, observed at the given time.
func Sign(sk *pqsig.PrivateKey, cp log.Checkpoint, observed time.Time) (Cosignature, error) {
	observed = observed.UTC().Truncate(time.Second)
	msg, err := CosignedBytes(cp.Origin, cp.TreeSize, cp.RootHash, observed)
	if err != nil {
		return Cosignature{}, err
	}
	sig, err := sk.Sign(msg, []byte(CosignContext))
	if err != nil {
		return Cosignature{}, err
	}
	return Cosignature{
		Witness:   sk.Public().Fingerprint(),
		Timestamp: observed,
		Signature: sig,
	}, nil
}

// Verify checks that c is pk's valid cosignature of cp.
func (c Cosignature) Verify(cp log.Checkpoint, pk *pqsig.PublicKey) error {
	if strings.ToLower(c.Witness) != pk.Fingerprint() {
		return fmt.Errorf("cosignature names witness %s, key is %s", c.Witness, pk.Fingerprint())
	}
	msg, err := CosignedBytes(cp.Origin, cp.TreeSize, cp.RootHash, c.Timestamp)
	if err != nil {
		return err
	}
	if !pk.Verify(msg, []byte(CosignContext), c.Signature) {
		return fmt.Errorf("cosignature signature is invalid")
	}
	return nil
}

// Valid is one distinct trusted witness whose cosignature checked out.
type Valid struct {
	Witness   string
	Timestamp time.Time
}

// Tally is the outcome of counting cosignatures against trusted keys.
type Tally struct {
	// Valid holds one entry per distinct trusted witness with a valid
	// cosignature, oldest observation first.
	Valid []Valid
	// Ignored describes every cosignature that did not count: from an
	// unknown witness, with a bad signature, or a duplicate of a witness
	// that was already counted.
	Ignored []string
}

// Count validates cosigs against cp using only the trusted keys. A witness
// is identified by its key, so however many cosignatures one key made, it is
// counted once (with its earliest valid observation time). Cosignatures from
// keys that are not trusted, and invalid ones, are reported in Ignored but
// never count.
func Count(cp log.Checkpoint, cosigs []Cosignature, trusted []*pqsig.PublicKey) Tally {
	byFP := make(map[string]*pqsig.PublicKey, len(trusted))
	for _, pk := range trusted {
		byFP[pk.Fingerprint()] = pk
	}
	best := map[string]time.Time{}
	var t Tally
	for i, c := range cosigs {
		fp := strings.ToLower(c.Witness)
		pk, ok := byFP[fp]
		if !ok {
			t.Ignored = append(t.Ignored, fmt.Sprintf("cosignature %d: witness %s is not a trusted key", i, short(fp)))
			continue
		}
		if err := c.Verify(cp, pk); err != nil {
			t.Ignored = append(t.Ignored, fmt.Sprintf("cosignature %d (witness %s): %v", i, short(fp), err))
			continue
		}
		if prev, dup := best[fp]; dup {
			t.Ignored = append(t.Ignored, fmt.Sprintf("cosignature %d: duplicate of witness %s, counted once", i, short(fp)))
			if c.Timestamp.Before(prev) {
				best[fp] = c.Timestamp
			}
			continue
		}
		best[fp] = c.Timestamp
	}
	for fp, ts := range best {
		t.Valid = append(t.Valid, Valid{Witness: fp, Timestamp: ts})
	}
	sort.Slice(t.Valid, func(i, j int) bool {
		if !t.Valid[i].Timestamp.Equal(t.Valid[j].Timestamp) {
			return t.Valid[i].Timestamp.Before(t.Valid[j].Timestamp)
		}
		return t.Valid[i].Witness < t.Valid[j].Witness
	})
	return t
}

// QuorumTime returns the time by which k distinct trusted witnesses had all
// observed the checkpoint: the k-th earliest valid observation.
func (t Tally) QuorumTime(k int) (time.Time, bool) {
	if k < 1 || k > len(t.Valid) {
		return time.Time{}, false
	}
	return t.Valid[k-1].Timestamp, true
}

// DistinctKeys returns the number of distinct keys in keys.
func DistinctKeys(keys []*pqsig.PublicKey) int {
	seen := map[string]bool{}
	for _, k := range keys {
		seen[k.Fingerprint()] = true
	}
	return len(seen)
}

func short(fp string) string {
	if len(fp) > 16 {
		return fp[:16]
	}
	return fp
}
