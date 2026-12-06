package witness

import (
	"errors"
	"testing"
)

// Two processes holding one witness folder could each accept a different
// checkpoint of the same size and cosign both. The folder has one holder.
func TestOneHolderPerWitnessFolder(t *testing.T) {
	f := newFakeLog(t)
	w, dir := newWitness(t, f, nil)
	if _, err := Open(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open: got %v, want ErrLocked", err)
	}
	if _, err := Init(dir, f.sk.Public(), ""); !errors.Is(err, ErrLocked) {
		t.Fatalf("Init on a held folder: got %v, want ErrLocked", err)
	}
	// Reading the state while a server runs is allowed and cannot cosign.
	ro, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ro.KeyInfo().Fingerprint != w.KeyInfo().Fingerprint {
		t.Error("read-only open sees another key")
	}
	ro.Close()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open after Close: %v", err)
	}
	w2.Close()
}
