package proof

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghost1412/forelock/pkg/hashing"
	"github.com/ghost1412/forelock/pkg/log"
	"github.com/ghost1412/forelock/pkg/pqsig"
)

func fileEntry(content string) log.Entry {
	return log.Entry{
		Type:     log.TypeFile,
		Artifact: log.Artifact{Digests: hashing.SumBytes([]byte(content)), Size: int64(len(content))},
	}
}

type fixture struct {
	entries []log.Entry
	res     *log.Result
	pk      *pqsig.PublicKey
}

func newFixture(t *testing.T, n int) *fixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "log")
	pk, err := log.Init(dir, "proof-test")
	if err != nil {
		t.Fatal(err)
	}
	l, err := log.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var es []log.Entry
	for i := 0; i < n; i++ {
		es = append(es, fileEntry(strings.Repeat("d", i+1)))
	}
	res, err := l.Append(es)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{es, res, pk}
}

func (f *fixture) bundle(t *testing.T, i int, embed bool) *Bundle {
	t.Helper()
	b, err := New(f.entries[i], f.res, i, embed)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func expectFor(e log.Entry) Expect { return Expect{Type: e.Type, Artifact: e.Artifact} }

func TestVerifyOK(t *testing.T) {
	f := newFixture(t, 5)
	for i := range f.entries {
		b := f.bundle(t, i, true)
		res, err := Verify(b, expectFor(f.entries[i]), Options{TrustedKey: f.pk})
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		if !res.KeyTrusted || res.LeafIndex != uint64(i) || res.Fingerprint != f.pk.Fingerprint() {
			t.Fatalf("unexpected result %+v", res)
		}
	}
}

func TestEmbeddedKeyOnlyIsFlaggedUntrusted(t *testing.T) {
	f := newFixture(t, 1)
	res, err := Verify(f.bundle(t, 0, true), expectFor(f.entries[0]), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.KeyTrusted {
		t.Fatal("embedded-key verification must not be reported as trusted")
	}
}

func TestNoKeyAvailable(t *testing.T) {
	f := newFixture(t, 1)
	b := f.bundle(t, 0, false)
	if _, err := Verify(b, expectFor(f.entries[0]), Options{}); !errors.Is(err, ErrNoKey) {
		t.Fatalf("got %v, want ErrNoKey", err)
	}
	if _, err := Verify(b, expectFor(f.entries[0]), Options{TrustedKey: f.pk}); err != nil {
		t.Fatalf("trusted key without embedded key: %v", err)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	f := newFixture(t, 3)
	data, err := f.bundle(t, 2, true).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(b, expectFor(f.entries[2]), Options{TrustedKey: f.pk}); err != nil {
		t.Fatal(err)
	}
}

func TestSingleEntryBundleHasEmptyProofArray(t *testing.T) {
	f := newFixture(t, 1)
	data, _ := f.bundle(t, 0, false).Marshal()
	if !strings.Contains(string(data), `"inclusion_proof": []`) {
		t.Fatalf("expected an empty array, got:\n%s", data)
	}
}

func TestParseRejects(t *testing.T) {
	f := newFixture(t, 1)
	good, _ := f.bundle(t, 0, true).Marshal()
	s := string(good)
	bad := map[string]string{
		"not json":      "nope",
		"wrong format":  strings.Replace(s, `"forelock-proof"`, `"other"`, 1),
		"wrong version": strings.Replace(s, `"version": 1`, `"version": 3`, 1),
		"version zero":  strings.Replace(s, `"version": 1`, `"version": 0`, 1),
		"unknown field": strings.Replace(s, `"leaf_index"`, `"extra": 1, "leaf_index"`, 1),
		"trailing data": s + "{}",
		"bad hash":      strings.Replace(s, `"root_hash": "`, `"root_hash": "zz`, 1),
	}
	for name, in := range bad {
		if _, err := Parse([]byte(in)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: got %v, want ErrFormat", name, err)
		}
	}
}

func TestTamperingFails(t *testing.T) {
	f := newFixture(t, 6)
	other, _ := pqsig.GenerateKey()
	const idx = 3
	want := expectFor(f.entries[idx])

	tests := []struct {
		name    string
		mutate  func(b *Bundle, w *Expect, o *Options)
		wantErr error
	}{
		{"modified artifact digest", func(b *Bundle, w *Expect, o *Options) {
			w.Artifact.Digests.SHA256 = strings.Repeat("0", 64)
		}, ErrArtifactMismatch},
		{"only SHA3 differs", func(b *Bundle, w *Expect, o *Options) {
			w.Artifact.Digests.SHA3256 = strings.Repeat("0", 64)
		}, ErrArtifactMismatch},
		{"modified size", func(b *Bundle, w *Expect, o *Options) { w.Artifact.Size++ }, ErrArtifactMismatch},
		{"wrong type expected", func(b *Bundle, w *Expect, o *Options) { w.Type = log.TypeGitCommit }, ErrArtifactMismatch},
		{"unexpected signed data", func(b *Bundle, w *Expect, o *Options) { w.SignedData = &w.Artifact }, ErrArtifactMismatch},
		{"missing metadata", func(b *Bundle, w *Expect, o *Options) { w.Metadata = map[string]string{"k": "v"} }, ErrArtifactMismatch},
		{"entry label changed", func(b *Bundle, w *Expect, o *Options) { b.Entry.Label = "forged" }, ErrInclusion},
		{"entry metadata added", func(b *Bundle, w *Expect, o *Options) {
			b.Entry.Metadata = map[string]string{"a": "b"}
		}, ErrInclusion},
		{"entry digest swapped for a forged one", func(b *Bundle, w *Expect, o *Options) {
			forged := fileEntry("forged")
			b.Entry = forged
			w.Artifact = forged.Artifact
		}, ErrInclusion},
		{"leaf index changed", func(b *Bundle, w *Expect, o *Options) { b.LeafIndex = 2 }, ErrInclusion},
		{"leaf index out of range", func(b *Bundle, w *Expect, o *Options) { b.LeafIndex = 99 }, ErrInclusion},
		{"proof node flipped", func(b *Bundle, w *Expect, o *Options) { b.InclusionProof[0][5] ^= 1 }, ErrInclusion},
		{"proof truncated", func(b *Bundle, w *Expect, o *Options) { b.InclusionProof = b.InclusionProof[1:] }, ErrInclusion},
		{"forged checkpoint root", func(b *Bundle, w *Expect, o *Options) { b.Checkpoint.RootHash[0] ^= 1 }, ErrInclusion},
		// The size is only bound to the root by the signature.
		{"forged tree size", func(b *Bundle, w *Expect, o *Options) { b.Checkpoint.TreeSize = 7 }, ErrSignature},
		{"forged origin", func(b *Bundle, w *Expect, o *Options) { b.Checkpoint.Origin = "evil" }, ErrSignature},
		{"forged timestamp", func(b *Bundle, w *Expect, o *Options) {
			b.Checkpoint.Timestamp = b.Checkpoint.Timestamp.AddDate(-5, 0, 0)
		}, ErrSignature},
		{"modified signature", func(b *Bundle, w *Expect, o *Options) { b.Checkpoint.Signature[100] ^= 1 }, ErrSignature},
		{"truncated signature", func(b *Bundle, w *Expect, o *Options) {
			b.Checkpoint.Signature = b.Checkpoint.Signature[:10]
		}, ErrSignature},
		{"wrong trusted key", func(b *Bundle, w *Expect, o *Options) { o.TrustedKey = other.Public() }, ErrKeyMismatch},
		{"fingerprint changed", func(b *Bundle, w *Expect, o *Options) {
			b.LogKey.Fingerprint = strings.Repeat("0", 64)
		}, ErrFormat},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := cloneBundle(t, f.bundle(t, idx, true))
			w, o := want, Options{TrustedKey: f.pk}
			tc.mutate(b, &w, &o)
			_, err := Verify(b, w, o)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestSignatureEntryRequiresBothDigests(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	pk, _ := log.Init(dir, "sig-test")
	l, _ := log.Open(dir)
	defer l.Close()
	sig := log.Artifact{Digests: hashing.SumBytes([]byte("sig")), Size: 3}
	data := log.Artifact{Digests: hashing.SumBytes([]byte("data")), Size: 4}
	e := log.Entry{Type: log.TypeDetachedSignature, Artifact: sig, SignedData: &data}
	res, err := l.Append([]log.Entry{e})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := New(e, res, 0, true)
	opts := Options{TrustedKey: pk}
	if _, err := Verify(b, Expect{Artifact: sig, SignedData: &data}, opts); err != nil {
		t.Fatal(err)
	}
	other := log.Artifact{Digests: hashing.SumBytes([]byte("other data")), Size: 10}
	if _, err := Verify(b, Expect{Artifact: sig, SignedData: &other}, opts); !errors.Is(err, ErrArtifactMismatch) {
		t.Errorf("modified signed data: %v", err)
	}
	if _, err := Verify(b, Expect{Artifact: sig}, opts); !errors.Is(err, ErrArtifactMismatch) {
		t.Errorf("signature verified without its data: %v", err)
	}
	if _, err := Verify(b, Expect{Artifact: other, SignedData: &data}, opts); !errors.Is(err, ErrArtifactMismatch) {
		t.Errorf("modified signature: %v", err)
	}
}

func TestNewRejectsBadReceiptIndex(t *testing.T) {
	f := newFixture(t, 1)
	if _, err := New(f.entries[0], f.res, 1, true); err == nil {
		t.Fatal("expected error")
	}
}

// cloneBundle deep-copies a bundle through its JSON form.
func cloneBundle(t *testing.T, b *Bundle) *Bundle {
	t.Helper()
	data, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// An attacker who runs their own log can produce a bundle that is internally
// consistent. It verifies only if the verifier trusts the embedded key.
func TestForgedLogFailsWithPinnedKey(t *testing.T) {
	genuine := newFixture(t, 1)
	attacker := newFixture(t, 1) // different log, different key
	b := attacker.bundle(t, 0, true)
	want := expectFor(attacker.entries[0])

	if _, err := Verify(b, want, Options{TrustedKey: genuine.pk}); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("pinned key: got %v, want ErrKeyMismatch", err)
	}
	res, err := Verify(b, want, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.KeyTrusted {
		t.Fatal("a self-consistent forged bundle must never be reported as trusted")
	}
}
