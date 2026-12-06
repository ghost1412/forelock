package main

import (
	"fmt"
	"strings"
	"unicode"
)

// safeText makes text that came from a proof or a feed safe to print on a
// terminal: control characters (including the C1 ones such as NEL and CSI),
// line and paragraph separators and bidirectional overrides are shown as
// <U+XXXX> instead of being sent to the terminal, where they could move the
// cursor or reorder what the reader sees.
func safeText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(' ')
		case unicode.IsControl(r), r == 0x2028, r == 0x2029,
			r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C:
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
