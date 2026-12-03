package log

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ghost1412/forelock/pkg/merkle"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

// Report summarizes a successful integrity check.
type Report struct {
	Entries        uint64
	Checkpoints    int
	Latest         SignedCheckpoint
	KeyFingerprint string
	// SLHKeyFingerprint is the fingerprint of the SLH-DSA key if the log
	// is dual-signing, empty otherwise.
	SLHKeyFingerprint string
	// DualCheckpoints counts the checkpoints that carry both signatures.
	// They are always the newest ones: history from before an upgrade is
	// single-signed and stays that way.
	DualCheckpoints int
}

// Verify audits the log stored in dir without modifying it. It rebuilds the
// Merkle tree from the stored entries and checks that
//
//   - every entry is well-formed;
//   - every stored checkpoint is correctly signed by the key in log.pub, has
//     the log's origin, and commits to exactly the first TreeSize entries;
//   - checkpoint sizes and timestamps never decrease, and a consistency proof
//     between each pair of consecutive checkpoints verifies;
//   - the latest checkpoint covers every stored entry;
//   - if slh.pub exists (dual mode), every dual-signed checkpoint has valid
//     ML-DSA and SLH-DSA signatures under the two published keys, no
//     single-signed checkpoint follows a dual-signed one (no downgrade), and
//     the latest checkpoint is dual-signed.
func Verify(dir string) (*Report, error) {
	cfg, err := readConfig(dir)
	if err != nil {
		return nil, err
	}
	pk, err := pqsig.ReadPublicKeyFile(filepath.Join(dir, FilePub))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", FilePub, err)
	}
	// If the private key is present it must belong to the published key.
	if sk, err := pqsig.ReadPrivateKeyFile(filepath.Join(dir, FileKey)); err == nil {
		if !bytes.Equal(sk.Public().Bytes(), pk.Bytes()) {
			return nil, fmt.Errorf("%s does not match %s", FileKey, FilePub)
		}
	}

	var slhPK *pqsig.SLHPublicKey
	if pub, err := pqsig.ReadSLHPublicKeyFile(filepath.Join(dir, FileSLHPub)); err == nil {
		slhPK = pub
		if sk, err := pqsig.ReadSLHPrivateKeyFile(filepath.Join(dir, FileSLHKey)); err == nil && !sk.Public().Equal(pub) {
			return nil, fmt.Errorf("%s does not match %s", FileSLHKey, FileSLHPub)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reading %s: %w", FileSLHPub, err)
	}

	var tree merkle.Tree
	if err := readLines(filepath.Join(dir, FileEntries), func(n int, line []byte) error {
		e, err := decodeEntry(line)
		if err != nil {
			return fmt.Errorf("%s line %d: %w", FileEntries, n, err)
		}
		lh, err := e.LeafHash()
		if err != nil {
			return fmt.Errorf("%s line %d: %w", FileEntries, n, err)
		}
		tree.Append(lh)
		return nil
	}); err != nil {
		return nil, err
	}

	var prev *SignedCheckpoint
	count, dualCount := 0, 0
	err = readLines(filepath.Join(dir, FileCheckpoints), func(n int, line []byte) error {
		cp, err := decodeCheckpoint(line)
		if err != nil {
			return fmt.Errorf("%s line %d: %w", FileCheckpoints, n, err)
		}
		if err := checkCheckpoint(cp, cfg.Origin, pk, &tree, prev); err != nil {
			return fmt.Errorf("%s line %d (tree size %d): %w", FileCheckpoints, n, cp.TreeSize, err)
		}
		if err := checkDual(cp, slhPK, dualCount > 0); err != nil {
			return fmt.Errorf("%s line %d (tree size %d): %w", FileCheckpoints, n, cp.TreeSize, err)
		}
		if cp.IsDual() {
			dualCount++
		}
		prev = &cp
		count++
		return nil
	})
	if err != nil {
		return nil, err
	}
	if prev == nil {
		return nil, errors.New("no checkpoints stored")
	}
	if prev.TreeSize != tree.Size() {
		return nil, fmt.Errorf("%d stored entries are not covered by any checkpoint (latest covers %d of %d)",
			tree.Size()-prev.TreeSize, prev.TreeSize, tree.Size())
	}
	if slhPK != nil && !prev.IsDual() {
		return nil, fmt.Errorf("%s exists but the latest checkpoint is not dual-signed: the upgrade did not finish (run `forelock log upgrade --dual`), or the log was downgraded", FileSLHPub)
	}
	rep := &Report{
		Entries:         tree.Size(),
		Checkpoints:     count,
		Latest:          *prev,
		KeyFingerprint:  pk.Fingerprint(),
		DualCheckpoints: dualCount,
	}
	if slhPK != nil {
		rep.SLHKeyFingerprint = slhPK.Fingerprint()
	}
	return rep, nil
}

// checkDual enforces the dual-signing rules for one checkpoint. After the
// first dual-signed checkpoint every later one must be dual-signed too.
func checkDual(cp SignedCheckpoint, slhPK *pqsig.SLHPublicKey, sawDual bool) error {
	if !cp.IsDual() {
		if sawDual {
			return errors.New("single-signed checkpoint after a dual-signed one (downgrade)")
		}
		return nil
	}
	if slhPK == nil {
		return fmt.Errorf("checkpoint is dual-signed but %s is missing", FileSLHPub)
	}
	return cp.VerifySLH(slhPK)
}

func checkCheckpoint(cp SignedCheckpoint, origin string, pk *pqsig.PublicKey, tree *merkle.Tree, prev *SignedCheckpoint) error {
	if cp.Origin != origin {
		return fmt.Errorf("origin %q, expected %q", cp.Origin, origin)
	}
	if err := cp.Verify(pk); err != nil {
		return err
	}
	root, err := tree.Root(cp.TreeSize)
	if err != nil {
		return fmt.Errorf("checkpoint covers more entries than are stored: %w", err)
	}
	if root != cp.RootHash {
		return errors.New("root hash does not match the stored entries")
	}
	if prev == nil {
		return nil
	}
	if cp.TreeSize < prev.TreeSize {
		return errors.New("tree size decreased")
	}
	if cp.Timestamp.Before(prev.Timestamp) {
		return errors.New("timestamp went backwards")
	}
	if prev.TreeSize == 0 {
		return nil // everything is consistent with the empty tree
	}
	proof, err := tree.ConsistencyProof(prev.TreeSize, cp.TreeSize)
	if err != nil {
		return err
	}
	if err := merkle.VerifyConsistency(prev.TreeSize, cp.TreeSize, prev.RootHash, cp.RootHash, proof); err != nil {
		return fmt.Errorf("not consistent with the previous checkpoint: %w", err)
	}
	return nil
}
