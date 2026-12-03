package pqsig

import (
	"crypto/rand"
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// This file wraps SLH-DSA-SHAKE-128s (FIPS 205) from Cloudflare CIRCL. It is
// the optional second signature scheme of dual-signed checkpoints: unlike
// ML-DSA it rests only on the security of the SHAKE256 hash function, so a
// checkpoint signed with both stays authentic as long as either holds.
//
// Keys use the same PEM-style layout as ML-DSA keys: the body is the raw
// FIPS 205 encoding, base64 wrapped.
//
//	-----BEGIN FORELOCK SLH-DSA-SHAKE-128s PUBLIC KEY-----
//	<base64 of the 32-byte public key: PK.seed || PK.root>
//	-----END FORELOCK SLH-DSA-SHAKE-128s PUBLIC KEY-----
//
// A key's fingerprint is the lowercase hex SHA-256 of the raw public key
// bytes, exactly as for ML-DSA keys.

// SLHParamSet is the one SLH-DSA parameter set Forelock uses. See
// docs/proof-format.md for why it was chosen.
const SLHParamSet = "SLH-DSA-SHAKE-128s"

const slhID = slhdsa.SHAKE_128s

// Sizes in bytes of the SLH-DSA-SHAKE-128s objects (FIPS 205, Table 2).
const (
	SLHPublicKeySize  = 32
	SLHPrivateKeySize = 64
	SLHSignatureSize  = 7856
)

// PEM block types used for SLH-DSA key files.
const (
	SLHPublicPEMType  = "FORELOCK SLH-DSA-SHAKE-128s PUBLIC KEY"
	SLHPrivatePEMType = "FORELOCK SLH-DSA-SHAKE-128s PRIVATE KEY"
)

// SLHPublicKey is an SLH-DSA-SHAKE-128s public key.
type SLHPublicKey struct{ k slhdsa.PublicKey }

// SLHPrivateKey is an SLH-DSA-SHAKE-128s private key.
type SLHPrivateKey struct{ k slhdsa.PrivateKey }

// GenerateSLHKey creates a fresh SLH-DSA-SHAKE-128s key pair using the
// system random source.
func GenerateSLHKey() (*SLHPrivateKey, error) {
	_, sk, err := slhdsa.GenerateKey(rand.Reader, slhID)
	if err != nil {
		return nil, err
	}
	return &SLHPrivateKey{sk}, nil
}

// Public returns the public key matching sk.
func (sk *SLHPrivateKey) Public() *SLHPublicKey { return &SLHPublicKey{sk.k.PublicKey()} }

// Bytes returns the FIPS 205 encoding of the private key.
func (sk *SLHPrivateKey) Bytes() []byte {
	b, err := sk.k.MarshalBinary()
	if err != nil {
		panic("pqsig: " + err.Error()) // cannot happen: fixed-size encoding
	}
	return b
}

// Sign signs msg under the context string ctx (at most 255 bytes) with the
// pure SLH-DSA signing interface of FIPS 205. The context provides domain
// separation. Signing is randomized (hedged) as FIPS 205 recommends. SLH-DSA
// is stateless: there is no state to lose or reuse. Signing takes about
// 0.75 s with this parameter set.
func (sk *SLHPrivateKey) Sign(msg, ctx []byte) ([]byte, error) {
	return slhdsa.SignRandomized(&sk.k, rand.Reader, slhdsa.NewMessage(msg), ctx)
}

// Verify reports whether sig is a valid signature of msg under ctx.
func (pk *SLHPublicKey) Verify(msg, ctx, sig []byte) bool {
	if len(sig) != SLHSignatureSize || len(ctx) > 255 {
		return false
	}
	return slhdsa.Verify(&pk.k, slhdsa.NewMessage(msg), sig, ctx)
}

// Bytes returns the FIPS 205 encoding of the public key.
func (pk *SLHPublicKey) Bytes() []byte {
	b, err := pk.k.MarshalBinary()
	if err != nil {
		panic("pqsig: " + err.Error())
	}
	return b
}

// Fingerprint returns the lowercase hex SHA-256 of the public key bytes.
func (pk *SLHPublicKey) Fingerprint() string { return Fingerprint(pk.Bytes()) }

// ParseSLHPublicKey decodes a raw FIPS 205 public key.
func ParseSLHPublicKey(b []byte) (*SLHPublicKey, error) {
	if len(b) != SLHPublicKeySize {
		return nil, fmt.Errorf("pqsig: SLH-DSA public key is %d bytes, want %d", len(b), SLHPublicKeySize)
	}
	pk := slhdsa.PublicKey{ID: slhID}
	if err := pk.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return &SLHPublicKey{pk}, nil
}

// ParseSLHPrivateKey decodes a raw FIPS 205 private key.
func ParseSLHPrivateKey(b []byte) (*SLHPrivateKey, error) {
	if len(b) != SLHPrivateKeySize {
		return nil, fmt.Errorf("pqsig: SLH-DSA private key is %d bytes, want %d", len(b), SLHPrivateKeySize)
	}
	sk := slhdsa.PrivateKey{ID: slhID}
	if err := sk.UnmarshalBinary(b); err != nil {
		return nil, err
	}
	return &SLHPrivateKey{sk}, nil
}

// MarshalSLHPublicKey returns the PEM encoding of pk.
func MarshalSLHPublicKey(pk *SLHPublicKey) []byte { return encodePEM(SLHPublicPEMType, pk.Bytes()) }

// MarshalSLHPrivateKey returns the PEM encoding of sk.
func MarshalSLHPrivateKey(sk *SLHPrivateKey) []byte { return encodePEM(SLHPrivatePEMType, sk.Bytes()) }

// UnmarshalSLHPublicKey parses a PEM-encoded SLH-DSA public key.
func UnmarshalSLHPublicKey(data []byte) (*SLHPublicKey, error) {
	b, err := decodePEM(data, SLHPublicPEMType)
	if err != nil {
		return nil, err
	}
	return ParseSLHPublicKey(b)
}

// UnmarshalSLHPrivateKey parses a PEM-encoded SLH-DSA private key.
func UnmarshalSLHPrivateKey(data []byte) (*SLHPrivateKey, error) {
	b, err := decodePEM(data, SLHPrivatePEMType)
	if err != nil {
		return nil, err
	}
	return ParseSLHPrivateKey(b)
}

// WriteSLHPrivateKeyFile writes sk to a new file readable only by the owner
// (mode 0600). It fails if the file already exists.
func WriteSLHPrivateKeyFile(path string, sk *SLHPrivateKey) error {
	return writeNew(path, MarshalSLHPrivateKey(sk), 0o600)
}

// WriteSLHPublicKeyFile writes pk to a new, world-readable file. It fails if
// the file already exists.
func WriteSLHPublicKeyFile(path string, pk *SLHPublicKey) error {
	return writeNew(path, MarshalSLHPublicKey(pk), 0o644)
}

// ReadSLHPrivateKeyFile loads a PEM SLH-DSA private key file.
func ReadSLHPrivateKeyFile(path string) (*SLHPrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return UnmarshalSLHPrivateKey(data)
}

// ReadSLHPublicKeyFile loads a PEM SLH-DSA public key file.
func ReadSLHPublicKeyFile(path string) (*SLHPublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return UnmarshalSLHPublicKey(data)
}

// Equal reports whether two SLH-DSA public keys are identical.
func (pk *SLHPublicKey) Equal(o *SLHPublicKey) bool {
	if pk == nil || o == nil {
		return pk == o
	}
	return pk.k.Equal(o.k)
}
