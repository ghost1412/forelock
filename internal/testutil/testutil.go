// Package testutil holds small helpers shared by Forelock's tests.
package testutil

import "testing"

// SkipUnderRace skips t when the race detector is on. SLH-DSA-SHAKE-128s
// signing takes about 0.75 s normally but about 21 s under -race (the
// detector instruments the pure-Go Keccak inside CIRCL, a ~28x slowdown), so
// tests that sign many dual checkpoints would take minutes. Every test
// skipped this way runs in a plain `go test`; the race run keeps one or two
// real dual signatures per package.
func SkipUnderRace(t testing.TB, why string) {
	t.Helper()
	if Race {
		t.Skipf("skipped under -race: %s (SLH-DSA signing is ~28x slower with the race detector)", why)
	}
}
