package ots

import (
	"bytes"
	"testing"
	"time"
)

// siblings encodes a node with n different "append" operations, each followed
// by a timestamp holding one attestation with an unknown tag.
func siblings(n int) []byte {
	var b bytes.Buffer
	for i := 0; i < n; i++ {
		if i < n-1 {
			b.WriteByte(0xff)
		}
		b.WriteByte(byte(OpAppend))
		b.WriteByte(2) // argument length
		b.Write([]byte{byte(i), byte(i >> 8)})
		b.WriteByte(0x00)                             // attestation follows
		b.Write([]byte{1, 2, 3, 4, 5, 6, 7, byte(i)}) // its tag
		b.WriteByte(0)                                // empty payload
	}
	return b.Bytes()
}

// A node with a huge number of sibling operations used to cost quadratic time
// in the duplicate check; there is a limit now.
func TestParseLimitsSiblingSteps(t *testing.T) {
	if _, err := ParseTimestamp(siblings(MaxSteps)); err != nil {
		t.Fatalf("a node with exactly MaxSteps operations: %v", err)
	}
	start := time.Now()
	if _, err := ParseTimestamp(siblings(MaxSteps + 1)); err == nil {
		t.Fatal("a node with more than MaxSteps operations parsed")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("refusing took %v", d)
	}
}

// Evaluating a hostile tree stops at a limit instead of allocating a path
// per attestation without end.
func TestLeavesAreLimited(t *testing.T) {
	many := &Timestamp{Attestations: make([]Attestation, MaxLeaves+500)}
	leaves, problems := many.Leaves(make([]byte, 32))
	if len(leaves) != MaxLeaves || len(problems) == 0 {
		t.Errorf("attestations: %d leaves, %d problems", len(leaves), len(problems))
	}
	deep := &Timestamp{}
	for i := 0; i < MaxEvalSteps+1000; i++ {
		deep.Steps = append(deep.Steps, Step{Op: OpSHA256, Next: &Timestamp{Attestations: make([]Attestation, 1)}})
	}
	leaves, problems = deep.Leaves(make([]byte, 32))
	if len(leaves) > MaxEvalSteps || len(problems) == 0 {
		t.Errorf("steps: %d leaves, %d problems", len(leaves), len(problems))
	}
	small := &Timestamp{Steps: []Step{{Op: OpSHA256, Next: &Timestamp{Attestations: make([]Attestation, 1)}}}}
	if leaves, problems = small.Leaves(make([]byte, 32)); len(leaves) != 1 || len(problems) != 0 {
		t.Errorf("a normal timestamp: %d leaves, %v", len(leaves), problems)
	}
}
