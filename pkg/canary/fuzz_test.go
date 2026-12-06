package canary

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzParseFeed feeds arbitrary bytes to the strict feed parser and, when they
// parse, to signature verification. Neither may panic. The seeds are a valid
// signed feed and a few truncations of it, built by the same helper the unit
// tests use.
func FuzzParseFeed(f *testing.F) {
	feed, sk := signedFeed(f, Green, Watch)
	valid, err := feed.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add(valid[:len(valid)/2])
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	pk := sk.Public()
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseFeed(data)
		if err != nil {
			return
		}
		_, _ = parsed.Verify(pk)
		_, _ = parsed.Canonical()
	})
}

func TestReadFeedRefusesHugeFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "feed.json")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxFeedFileSize + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := ReadFeed(p); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("a file over the limit: %v", err)
	}
}
