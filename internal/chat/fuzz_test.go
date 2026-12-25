package chat

import (
	"testing"
	"unicode"
)

// Whatever arrives, nothing that drives a terminal is printed.
func FuzzSanitize(f *testing.F) {
	f.Add([]byte("\x1b[2J\r\n\u009b\u202e\u200d ok\xff"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, r := range Sanitize(b) {
			if unicode.IsControl(r) || r == '\n' || (unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d') ||
				unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
				t.Fatalf("%q let through %U", b, r)
			}
		}
	})
}
