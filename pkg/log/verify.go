package log

import (
	"bytes"
	"errors"
	"fmt"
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
}

// Verify audits the log stored in dir without modifying it. It rebuilds the
// Merkle tree from the stored entries and checks that
//
//   - every entry is well-formed;
//   - every stored checkpoint is correctly signed by the key in log.pub, has
//     the log's origin, and commits to exactly the first TreeSize entries;
//   - checkpoint sizes and timestamps never decrease, and a consistency proof
//     between each pair of consecutive checkpoints verifies;
//   - the latest checkpoint covers every stored entry.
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
	count := 0
	err = readLines(filepath.Join(dir, FileCheckpoints), func(n int, line []byte) error {
		cp, err := decodeCheckpoint(line)
		if err != nil {
			return fmt.Errorf("%s line %d: %w", FileCheckpoints, n, err)
		}
		if err := checkCheckpoint(cp, cfg.Origin, pk, &tree, prev); err != nil {
			return fmt.Errorf("%s line %d (tree size %d): %w", FileCheckpoints, n, cp.TreeSize, err)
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
	return &Report{
		Entries:        tree.Size(),
		Checkpoints:    count,
		Latest:         *prev,
		KeyFingerprint: pk.Fingerprint(),
	}, nil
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
