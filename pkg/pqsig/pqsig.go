// Package pqsig wraps ML-DSA-65 (FIPS 204) from Cloudflare CIRCL for signing
// log checkpoints.
//
// Keys are stored as PEM-style text files whose body is the raw FIPS 204
// encoding of the key (not PKCS#8/SPKI), base64 wrapped:
//
//	-----BEGIN FORELOCK ML-DSA-65 PUBLIC KEY-----
//	<base64 of the 1952-byte public key>
//	-----END FORELOCK ML-DSA-65 PUBLIC KEY-----
//
// A public key is identified by its fingerprint: the lowercase hex SHA-256 of
// the raw public key bytes.
package pqsig

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Sizes in bytes of the ML-DSA-65 objects.
const (
	PublicKeySize  = mldsa65.PublicKeySize
	PrivateKeySize = mldsa65.PrivateKeySize
	SignatureSize  = mldsa65.SignatureSize
)

// PEM block types used for key files.
const (
	PublicPEMType  = "FORELOCK ML-DSA-65 PUBLIC KEY"
	PrivatePEMType = "FORELOCK ML-DSA-65 PRIVATE KEY"
)

// PublicKey is an ML-DSA-65 public key.
type PublicKey struct{ k *mldsa65.PublicKey }

// PrivateKey is an ML-DSA-65 private key.
type PrivateKey struct{ k *mldsa65.PrivateKey }

// GenerateKey creates a fresh key pair using the system random source.
func GenerateKey() (*PrivateKey, error) {
	_, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{sk}, nil
}

// Public returns the public key matching sk.
func (sk *PrivateKey) Public() *PublicKey {
	return &PublicKey{sk.k.Public().(*mldsa65.PublicKey)}
}

// Bytes returns the FIPS 204 encoding of the private key.
func (sk *PrivateKey) Bytes() []byte { return sk.k.Bytes() }

// Sign signs msg under the context string ctx (at most 255 bytes). The
// context provides domain separation: a signature made under one context
// never verifies under another. Signing is randomized (hedged) as FIPS 204
// recommends.
func (sk *PrivateKey) Sign(msg, ctx []byte) ([]byte, error) {
	sig := make([]byte, SignatureSize)
	if err := mldsa65.SignTo(sk.k, msg, ctx, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

// Verify reports whether sig is a valid signature of msg under ctx.
func (pk *PublicKey) Verify(msg, ctx, sig []byte) bool {
	if len(sig) != SignatureSize {
		return false
	}
	return mldsa65.Verify(pk.k, msg, ctx, sig)
}

// Bytes returns the FIPS 204 encoding of the public key.
func (pk *PublicKey) Bytes() []byte { return pk.k.Bytes() }

// Fingerprint returns the lowercase hex SHA-256 of the public key bytes.
func (pk *PublicKey) Fingerprint() string { return Fingerprint(pk.Bytes()) }

// Fingerprint returns the lowercase hex SHA-256 of raw public key bytes.
func Fingerprint(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])
}

// ParsePublicKey decodes a raw FIPS 204 public key.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	pk := new(mldsa65.PublicKey)
	if err := pk.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return &PublicKey{pk}, nil
}

// ParsePrivateKey decodes a raw FIPS 204 private key.
func ParsePrivateKey(b []byte) (*PrivateKey, error) {
	sk := new(mldsa65.PrivateKey)
	if err := sk.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return &PrivateKey{sk}, nil
}

// MarshalPublicKey returns the PEM encoding of pk.
func MarshalPublicKey(pk *PublicKey) []byte { return encodePEM(PublicPEMType, pk.Bytes()) }

// MarshalPrivateKey returns the PEM encoding of sk.
func MarshalPrivateKey(sk *PrivateKey) []byte { return encodePEM(PrivatePEMType, sk.Bytes()) }

func encodePEM(blockType string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: b})
}

// UnmarshalPublicKey parses a PEM-encoded public key.
func UnmarshalPublicKey(data []byte) (*PublicKey, error) {
	b, err := decodePEM(data, PublicPEMType)
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(b)
}

// UnmarshalPrivateKey parses a PEM-encoded private key.
func UnmarshalPrivateKey(data []byte) (*PrivateKey, error) {
	b, err := decodePEM(data, PrivatePEMType)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKey(b)
}

func decodePEM(data []byte, wantType string) ([]byte, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("pqsig: no PEM block found")
	}
	if block.Type != wantType {
		return nil, fmt.Errorf("pqsig: PEM type is %q, want %q", block.Type, wantType)
	}
	return block.Bytes, nil
}

// WritePrivateKeyFile writes sk to a new file readable only by the owner. It
// fails if the file already exists.
func WritePrivateKeyFile(path string, sk *PrivateKey) error {
	return writeNew(path, MarshalPrivateKey(sk), 0o600)
}

// WritePublicKeyFile writes pk to a new, world-readable file. It fails if the
// file already exists.
func WritePublicKeyFile(path string, pk *PublicKey) error {
	return writeNew(path, MarshalPublicKey(pk), 0o644)
}

func writeNew(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ReadPrivateKeyFile loads a PEM private key file.
func ReadPrivateKeyFile(path string) (*PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return UnmarshalPrivateKey(data)
}

// ReadPublicKeyFile loads a PEM public key file.
func ReadPublicKeyFile(path string) (*PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return UnmarshalPublicKey(data)
}
