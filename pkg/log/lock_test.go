package log

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestOneWriterPerDirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := Init(dir, ""); err != nil {
		t.Fatal(err)
	}
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open: got %v, want ErrLocked", err)
	}
	if _, err := Upgrade(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("Upgrade of an open log: got %v, want ErrLocked", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l, err = Open(dir)
	if err != nil {
		t.Fatalf("Open after Close: %v", err)
	}
	l.Close()
}

// TestLockHelper is not a test: it is the second process of
// TestOtherProcessHoldsLock.
func TestLockHelper(t *testing.T) {
	dir := os.Getenv("FORELOCK_LOCK_HELPER")
	if dir == "" {
		t.Skip("helper process only")
	}
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	os.Stdout.WriteString("locked\n")
	time.Sleep(time.Minute) // killed by the parent
}

func TestOtherProcessHoldsLock(t *testing.T) {
	dir := t.TempDir()
	if _, err := Init(dir, ""); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockHelper$")
	cmd.Env = append(os.Environ(), "FORELOCK_LOCK_HELPER="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	if line, err := bufio.NewReader(out).ReadString('\n'); line != "locked\n" {
		t.Fatalf("helper said %q (%v)", line, err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("Open while another process holds the log: got %v, want ErrLocked", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	// Windows may release a dead process's locks a moment after it exits.
	var l *Log
	for i := 0; i < 50; i++ {
		if l, err = Open(dir); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("Open after the other process was killed: %v", err)
	}
	l.Close()
}
