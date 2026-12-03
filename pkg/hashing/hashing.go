// Package hashing computes the dual digests (SHA-256 and SHA3-256) that Q-Day
// Kit records for every artifact.
//
// Recording two unrelated hash families gives hash agility: if one of them is
// ever weakened, the other still binds the artifact, and the evidence can be
// renewed by re-anchoring under a stronger algorithm (the idea behind
// RFC 4998 evidence record renewal).
package hashing

import (
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// Digests holds the lowercase hex digests of one artifact.
type Digests struct {
	SHA256  string `json:"sha256"`
	SHA3256 string `json:"sha3-256"`
}

// Sum reads r to EOF and returns both digests and the number of bytes read.
// The data is read exactly once.
func Sum(r io.Reader) (Digests, int64, error) {
	a, b := sha256.New(), sha3.New256()
	n, err := io.Copy(io.MultiWriter(a, b), r)
	if err != nil {
		return Digests{}, n, err
	}
	return Digests{
		SHA256:  hex.EncodeToString(a.Sum(nil)),
		SHA3256: hex.EncodeToString(b.Sum(nil)),
	}, n, nil
}

// SumBytes returns the digests of data.
func SumBytes(data []byte) Digests {
	a := sha256.Sum256(data)
	b := sha3.Sum256(data)
	return Digests{SHA256: hex.EncodeToString(a[:]), SHA3256: hex.EncodeToString(b[:])}
}

// SumFile returns the digests and size of the file at path.
func SumFile(path string) (Digests, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return Digests{}, 0, err
	}
	defer f.Close()
	return Sum(f)
}

// Validate reports whether both digests are well-formed (64 lowercase hex
// characters).
func (d Digests) Validate() error {
	if err := checkHex256("sha256", d.SHA256); err != nil {
		return err
	}
	return checkHex256("sha3-256", d.SHA3256)
}

func checkHex256(name, s string) error {
	if len(s) != 64 {
		return fmt.Errorf("%s digest must be 64 hex characters, got %d", name, len(s))
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("%s digest must be lowercase hex", name)
		}
	}
	return nil
}
