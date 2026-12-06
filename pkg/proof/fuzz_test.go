package proof

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghost1412/forelock/pkg/log"
)

// FuzzParse feeds the strict bundle parser (all three versions, including the
// dual-signature fields) and, for anything it accepts, the verifier: neither
// may panic, and an accepted bundle must survive a marshal/parse round trip.
func FuzzParse(f *testing.F) {
	for _, name := range []string{"testdata/v1.qproof", "testdata/v2.qproof", "testdata/v3.qproof"} {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(`{"format":"forelock-proof","version":3}`))
	f.Add([]byte(`{"format":"forelock-proof","version":3,"slh_log_key":{"fingerprint":""},"checkpoint":{"key_binding":{},"slh_signature":""}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := Parse(data)
		if err != nil {
			return
		}
		_, _ = Verify(b, Expect{Type: log.TypeFile}, Options{})
		out, err := b.Marshal()
		if err != nil {
			t.Fatalf("accepted bundle does not marshal: %v", err)
		}
		again, err := Parse(out)
		if err != nil {
			t.Fatalf("accepted bundle does not re-parse: %v", err)
		}
		if again.Version != b.Version {
			t.Fatalf("version changed in round trip: %d -> %d", b.Version, again.Version)
		}
	})
}

func TestReadFileRefusesHugeFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "huge.qproof")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxFileSize + 1); err != nil { // a sparse file: no disk used
		t.Fatal(err)
	}
	f.Close()
	if _, err := ReadFile(p); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("a file over the limit: %v", err)
	}
}
