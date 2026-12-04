package pqsig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"

	"github.com/ghost1412/forelock/internal/testutil"
)

// slhKey is generated once: SLH-DSA-SHAKE-128s key generation takes ~0.1 s
// and signing ~0.75 s, so the tests share keys and sign sparingly.
var slhKey = func() *SLHPrivateKey {
	sk, err := GenerateSLHKey()
	if err != nil {
		panic(err)
	}
	return sk
}()

func TestSLHSignVerifyRoundTrip(t *testing.T) {
	msg, ctx := []byte("a checkpoint"), []byte("forelock-test-ctx")
	sig, err := slhKey.Sign(msg, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SLHSignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(sig), SLHSignatureSize)
	}
	pk := slhKey.Public()
	if !pk.Verify(msg, ctx, sig) {
		t.Fatal("valid signature rejected")
	}
	if pk.Verify([]byte("another"), ctx, sig) {
		t.Error("signature verified for another message")
	}
	if pk.Verify(msg, []byte("other-ctx"), sig) {
		t.Error("signature verified under another context")
	}
	other, err := GenerateSLHKey()
	if err != nil {
		t.Fatal(err)
	}
	if other.Public().Verify(msg, ctx, sig) {
		t.Error("signature verified under another key")
	}
	if pk.Verify(msg, ctx, sig[:len(sig)-1]) || pk.Verify(msg, ctx, append(append([]byte{}, sig...), 0)) {
		t.Error("wrong-length signature accepted")
	}
	if pk.Verify(msg, bytes.Repeat([]byte("x"), 256), sig) {
		t.Error("over-long context accepted")
	}
	for _, i := range []int{0, 15, 16, 5000, len(sig) - 1} {
		bad := append([]byte{}, sig...)
		bad[i] ^= 0x01
		if pk.Verify(msg, ctx, bad) {
			t.Errorf("signature with byte %d flipped verified", i)
		}
	}
}

func TestSLHKeySizesAndFingerprint(t *testing.T) {
	pk := slhKey.Public()
	if got := len(pk.Bytes()); got != SLHPublicKeySize {
		t.Errorf("public key is %d bytes, want %d", got, SLHPublicKeySize)
	}
	if got := len(slhKey.Bytes()); got != SLHPrivateKeySize {
		t.Errorf("private key is %d bytes, want %d", got, SLHPrivateKeySize)
	}
	sum := sha256.Sum256(pk.Bytes())
	if pk.Fingerprint() != hex.EncodeToString(sum[:]) {
		t.Error("fingerprint is not the SHA-256 of the public key bytes")
	}
}

func TestSLHKeyFiles(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath := filepath.Join(dir, "slh.key"), filepath.Join(dir, "slh.pub")
	if err := WriteSLHPrivateKeyFile(privPath, slhKey); err != nil {
		t.Fatal(err)
	}
	if err := WriteSLHPublicKeyFile(pubPath, slhKey.Public()); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(privPath)
	if err != nil {
		t.Fatal(err)
	}
	if testutil.PermsEnforced && st.Mode().Perm() != 0o600 {
		t.Errorf("private key mode is %v, want 0600", st.Mode().Perm())
	}
	raw, _ := os.ReadFile(privPath)
	if !strings.HasPrefix(string(raw), "-----BEGIN FORELOCK SLH-DSA-SHAKE-128s PRIVATE KEY-----") {
		t.Errorf("unexpected PEM header: %q", raw[:60])
	}
	if err := WriteSLHPrivateKeyFile(privPath, slhKey); err == nil {
		t.Error("overwriting an existing private key file must fail")
	}
	sk2, err := ReadSLHPrivateKeyFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	pk2, err := ReadSLHPublicKeyFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk2.Bytes(), slhKey.Bytes()) || !pk2.Equal(slhKey.Public()) {
		t.Error("key files did not round trip")
	}
	if !sk2.Public().Equal(pk2) {
		t.Error("private file does not match public file")
	}
	// An ML-DSA key file must not be accepted as an SLH-DSA key and back.
	mlPriv, _ := GenerateKey()
	if _, err := UnmarshalSLHPublicKey(MarshalPublicKey(mlPriv.Public())); err == nil {
		t.Error("ML-DSA public key parsed as SLH-DSA")
	}
	if _, err := UnmarshalPublicKey(MarshalSLHPublicKey(pk2)); err == nil {
		t.Error("SLH-DSA public key parsed as ML-DSA")
	}
	if _, err := UnmarshalSLHPrivateKey(MarshalSLHPublicKey(pk2)); err == nil {
		t.Error("public key PEM parsed as a private key")
	}
	if _, err := ParseSLHPublicKey(make([]byte, 31)); err == nil {
		t.Error("short public key accepted")
	}
	if _, err := ParseSLHPrivateKey(make([]byte, 65)); err == nil {
		t.Error("long private key accepted")
	}
}

// acvp mirrors pkg/pqsig/testdata/slh-dsa-shake-128s-acvp.json, a subset of
// the NIST ACVP FIPS 205 vectors shipped with CIRCL.
type acvp struct {
	ParameterSet string `json:"parameter_set"`
	Keygen       []struct {
		TcID   int    `json:"tcId"`
		SkSeed string `json:"skSeed"`
		SkPrf  string `json:"skPrf"`
		PkSeed string `json:"pkSeed"`
		Sk     string `json:"sk"`
		Pk     string `json:"pk"`
	} `json:"keygen"`
	Siggen []struct {
		TcID      int    `json:"tcId"`
		Sk        string `json:"sk"`
		Message   string `json:"message"`
		Context   string `json:"context"`
		Signature string `json:"signature"`
	} `json:"siggen_deterministic"`
	Sigver []struct {
		TcID      int    `json:"tcId"`
		Pk        string `json:"pk"`
		Message   string `json:"message"`
		Context   string `json:"context"`
		Signature string `json:"signature"`
		Passed    bool   `json:"passed"`
	} `json:"sigver"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSLHKnownAnswers checks the library and this wrapper against NIST ACVP
// vectors for SLH-DSA-SHAKE-128s: key generation from seeds, deterministic
// signing, and verification including vectors that must be rejected.
func TestSLHKnownAnswers(t *testing.T) {
	raw, err := os.ReadFile("testdata/slh-dsa-shake-128s-acvp.json")
	if err != nil {
		t.Fatal(err)
	}
	var v acvp
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.ParameterSet != SLHParamSet {
		t.Fatalf("vectors are for %q, wrapper uses %q", v.ParameterSet, SLHParamSet)
	}
	if len(v.Keygen) == 0 || len(v.Siggen) == 0 || len(v.Sigver) == 0 {
		t.Fatal("vector file is empty")
	}

	for _, k := range v.Keygen {
		seeds := append(append(unhex(t, k.SkSeed), unhex(t, k.SkPrf)...), unhex(t, k.PkSeed)...)
		pub, priv, err := slhdsa.GenerateKey(bytes.NewReader(seeds), slhdsa.SHAKE_128s)
		if err != nil {
			t.Fatal(err)
		}
		skb, _ := priv.MarshalBinary()
		pkb, _ := pub.MarshalBinary()
		if !bytes.Equal(skb, unhex(t, k.Sk)) || !bytes.Equal(pkb, unhex(t, k.Pk)) {
			t.Errorf("keygen tcId %d: key pair differs from the ACVP answer", k.TcID)
		}
		// The wrapper must parse and re-encode the vector's keys unchanged.
		sk, err := ParseSLHPrivateKey(unhex(t, k.Sk))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sk.Bytes(), unhex(t, k.Sk)) || !bytes.Equal(sk.Public().Bytes(), unhex(t, k.Pk)) {
			t.Errorf("keygen tcId %d: wrapper encoding differs", k.TcID)
		}
	}

	for _, s := range v.Siggen {
		sk, err := ParseSLHPrivateKey(unhex(t, s.Sk))
		if err != nil {
			t.Fatal(err)
		}
		msg, ctx, want := unhex(t, s.Message), unhex(t, s.Context), unhex(t, s.Signature)
		// Deterministic signing is only exposed by the library; it pins the
		// library's output to the NIST answer. (Signing takes ~21 s per
		// vector under -race, so this part only runs without it; the
		// verification half below always runs.)
		if !testutil.Race {
			priv := slhdsa.PrivateKey{ID: slhdsa.SHAKE_128s}
			if err := priv.UnmarshalBinary(unhex(t, s.Sk)); err != nil {
				t.Fatal(err)
			}
			got, err := slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(msg), ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("siggen tcId %d: deterministic signature differs from the ACVP answer", s.TcID)
			}
		}
		if !sk.Public().Verify(msg, ctx, want) {
			t.Errorf("siggen tcId %d: wrapper rejects the ACVP signature", s.TcID)
		}
	}

	pass, fail := 0, 0
	for _, s := range v.Sigver {
		pk, err := ParseSLHPublicKey(unhex(t, s.Pk))
		if err != nil {
			t.Fatal(err)
		}
		got := pk.Verify(unhex(t, s.Message), unhex(t, s.Context), unhex(t, s.Signature))
		if got != s.Passed {
			t.Errorf("sigver tcId %d: wrapper returned %v, ACVP expects %v", s.TcID, got, s.Passed)
		}
		if s.Passed {
			pass++
		} else {
			fail++
		}
	}
	if pass == 0 || fail == 0 {
		t.Errorf("vector subset must contain accepting and rejecting cases, got %d and %d", pass, fail)
	}
}

func BenchmarkSLHSign(b *testing.B) {
	msg, ctx := []byte("forelock checkpoint"), []byte("forelock-bench")
	for i := 0; i < b.N; i++ {
		if _, err := slhKey.Sign(msg, ctx); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(SLHSignatureSize, "sig-bytes")
}

func BenchmarkSLHVerify(b *testing.B) {
	msg, ctx := []byte("forelock checkpoint"), []byte("forelock-bench")
	sig, _ := slhKey.Sign(msg, ctx)
	pk := slhKey.Public()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !pk.Verify(msg, ctx, sig) {
			b.Fatal("verify failed")
		}
	}
}

func BenchmarkSLHGenerateKey(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := GenerateSLHKey(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMLDSASign(b *testing.B) {
	sk, _ := GenerateKey()
	msg, ctx := []byte("forelock checkpoint"), []byte("forelock-bench")
	for i := 0; i < b.N; i++ {
		if _, err := sk.Sign(msg, ctx); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(SignatureSize, "sig-bytes")
}

// FuzzUnmarshalSLH checks that malformed PEM and raw key bytes are rejected
// without panicking, and that accepted keys re-encode to the same bytes.
func FuzzUnmarshalSLH(f *testing.F) {
	f.Add(MarshalSLHPublicKey(slhKey.Public()))
	f.Add(MarshalSLHPrivateKey(slhKey))
	f.Add([]byte("-----BEGIN FORELOCK SLH-DSA-SHAKE-128s PUBLIC KEY-----\nAAAA\n-----END FORELOCK SLH-DSA-SHAKE-128s PUBLIC KEY-----\n"))
	f.Add(make([]byte, SLHPublicKeySize))
	f.Fuzz(func(t *testing.T, data []byte) {
		if pk, err := UnmarshalSLHPublicKey(data); err == nil {
			if got := reencodePublic(t, pk); !bytes.Equal(got, pk.Bytes()) {
				t.Fatal("public key does not round trip")
			}
		}
		if sk, err := UnmarshalSLHPrivateKey(data); err == nil {
			if len(sk.Bytes()) != SLHPrivateKeySize {
				t.Fatal("private key size")
			}
		}
		if pk, err := ParseSLHPublicKey(data); err == nil && !bytes.Equal(pk.Bytes(), data) {
			t.Fatal("raw public key does not round trip")
		}
		_, _ = ParseSLHPrivateKey(data)
	})
}

func reencodePublic(t *testing.T, pk *SLHPublicKey) []byte {
	t.Helper()
	again, err := UnmarshalSLHPublicKey(MarshalSLHPublicKey(pk))
	if err != nil {
		t.Fatal(err)
	}
	return again.Bytes()
}
