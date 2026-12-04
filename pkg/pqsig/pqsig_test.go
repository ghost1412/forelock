package pqsig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"github.com/ghost1412/forelock/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignVerify(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.Public()
	msg, ctx := []byte("hello"), []byte("ctx")
	sig, err := sk.Sign(msg, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize {
		t.Fatalf("signature is %d bytes", len(sig))
	}
	if !pk.Verify(msg, ctx, sig) {
		t.Fatal("valid signature rejected")
	}
	if pk.Verify([]byte("hellp"), ctx, sig) {
		t.Error("modified message accepted")
	}
	if pk.Verify(msg, []byte("other"), sig) {
		t.Error("different context accepted")
	}
	bad := bytes.Clone(sig)
	bad[10] ^= 1
	if pk.Verify(msg, ctx, bad) {
		t.Error("modified signature accepted")
	}
	if pk.Verify(msg, ctx, sig[:len(sig)-1]) {
		t.Error("short signature accepted")
	}
	other, _ := GenerateKey()
	if other.Public().Verify(msg, ctx, sig) {
		t.Error("signature verified under a different key")
	}
	if _, err := sk.Sign(msg, make([]byte, 256)); err == nil {
		t.Error("over-long context should fail")
	}
}

func TestFingerprint(t *testing.T) {
	sk, _ := GenerateKey()
	pk := sk.Public()
	sum := sha256.Sum256(pk.Bytes())
	if pk.Fingerprint() != hex.EncodeToString(sum[:]) {
		t.Fatal("fingerprint is not SHA-256 of the public key bytes")
	}
	if Fingerprint(pk.Bytes()) != pk.Fingerprint() {
		t.Fatal("Fingerprint helpers disagree")
	}
}

func TestPEMRoundTrip(t *testing.T) {
	sk, _ := GenerateKey()
	pub := MarshalPublicKey(sk.Public())
	if !strings.HasPrefix(string(pub), "-----BEGIN FORELOCK ML-DSA-65 PUBLIC KEY-----") {
		t.Fatalf("unexpected PEM header: %s", pub)
	}
	pk, err := UnmarshalPublicKey(pub)
	if err != nil || !bytes.Equal(pk.Bytes(), sk.Public().Bytes()) {
		t.Fatalf("public round trip: %v", err)
	}
	sk2, err := UnmarshalPrivateKey(MarshalPrivateKey(sk))
	if err != nil || !bytes.Equal(sk2.Bytes(), sk.Bytes()) {
		t.Fatalf("private round trip: %v", err)
	}
	sig, _ := sk2.Sign([]byte("m"), nil)
	if !pk.Verify([]byte("m"), nil, sig) {
		t.Fatal("restored key does not match")
	}
	// Wrong block type and garbage must be rejected.
	if _, err := UnmarshalPublicKey(MarshalPrivateKey(sk)); err == nil {
		t.Error("private PEM accepted as public key")
	}
	if _, err := UnmarshalPublicKey([]byte("garbage")); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := ParsePublicKey([]byte("short")); err == nil {
		t.Error("short public key accepted")
	}
	if _, err := ParsePrivateKey([]byte("short")); err == nil {
		t.Error("short private key accepted")
	}
}

func TestKeyFiles(t *testing.T) {
	dir := t.TempDir()
	sk, _ := GenerateKey()
	priv, pub := filepath.Join(dir, "k"), filepath.Join(dir, "k.pub")
	if err := WritePrivateKeyFile(priv, sk); err != nil {
		t.Fatal(err)
	}
	if err := WritePublicKeyFile(pub, sk.Public()); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(priv); testutil.PermsEnforced && st.Mode().Perm() != 0o600 {
		t.Errorf("private key mode = %v", st.Mode().Perm())
	}
	if err := WritePrivateKeyFile(priv, sk); err == nil {
		t.Error("existing key file was overwritten")
	}
	sk2, err := ReadPrivateKeyFile(priv)
	if err != nil || !bytes.Equal(sk2.Bytes(), sk.Bytes()) {
		t.Fatalf("ReadPrivateKeyFile: %v", err)
	}
	pk2, err := ReadPublicKeyFile(pub)
	if err != nil || pk2.Fingerprint() != sk.Public().Fingerprint() {
		t.Fatalf("ReadPublicKeyFile: %v", err)
	}
	if _, err := ReadPublicKeyFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file should fail")
	}
}
