package hashing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKnownVectors(t *testing.T) {
	tests := []struct {
		in, sha256, sha3 string
	}{
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"},
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
			"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"},
	}
	for _, tc := range tests {
		d := SumBytes([]byte(tc.in))
		if d.SHA256 != tc.sha256 || d.SHA3256 != tc.sha3 {
			t.Errorf("SumBytes(%q) = %+v", tc.in, d)
		}
		got, n, err := Sum(strings.NewReader(tc.in))
		if err != nil || n != int64(len(tc.in)) || got != d {
			t.Errorf("Sum(%q) = %+v, %d, %v", tc.in, got, n, err)
		}
		if err := d.Validate(); err != nil {
			t.Errorf("Validate: %v", err)
		}
	}
}

func TestSumFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, n, err := SumFile(p)
	if err != nil || n != 3 || d != SumBytes([]byte("abc")) {
		t.Fatalf("SumFile = %+v, %d, %v", d, n, err)
	}
	if _, _, err := SumFile(p + ".missing"); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestValidateRejects(t *testing.T) {
	good := SumBytes(nil)
	bad := []Digests{
		{SHA256: "abc", SHA3256: good.SHA3256},
		{SHA256: good.SHA256, SHA3256: strings.ToUpper(good.SHA3256)},
		{SHA256: good.SHA256, SHA3256: strings.Repeat("g", 64)},
	}
	for i, d := range bad {
		if d.Validate() == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}
