package main

import (
	"strings"
	"testing"
)

func TestKeyFileNotice(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "freebsd"} {
		if n := keyFileNotice(goos); n != "" {
			t.Errorf("%s: unexpected notice %q", goos, n)
		}
	}
	n := keyFileNotice("windows")
	if !strings.Contains(n, "does not enforce file modes") || !strings.Contains(n, "threat-model.md#private-key-files-on-windows") {
		t.Errorf("windows notice missing the explanation or link: %q", n)
	}
	if strings.Contains(n, "\n") {
		t.Errorf("notice must be one line: %q", n)
	}
}
