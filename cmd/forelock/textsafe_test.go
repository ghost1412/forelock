package main

import "testing"

func TestSafeText(t *testing.T) {
	for in, want := range map[string]string{
		"plain label":                 "plain label",
		"é ü 日本":                      "é ü 日本",
		"a\u0085witnesses: WITNESSED": "a<U+0085>witnesses: WITNESSED",
		"x\u009b31m":                  "x<U+009B>31m",
		"gnp.‮txt":                    "gnp.<U+202E>txt",
		"line break":                  "line<U+2028>break",
		"esc\x1b[2J":                  "esc<U+001B>[2J",
		"two\nlines":                  "two lines",
	} {
		if got := safeText(in); got != want {
			t.Errorf("safeText(%q) = %q, want %q", in, got, want)
		}
	}
}
