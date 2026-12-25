package chat

import (
	"strings"
	"unicode"
)

// Sanitize makes text from the network safe to print. Anything that is not a
// printable character or a plain space is replaced, which removes terminal
// escape codes, newlines and text-direction overrides. The two zero-width
// joiners are kept: emoji such as families and flags, and Persian and several
// Indic scripts, need them, and they cannot move the cursor or reorder text.
func Sanitize(b []byte) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case r == '\u200c', r == '\u200d', unicode.IsPrint(r):
			return r
		}
		return unicode.ReplacementChar
	}, strings.ToValidUTF8(string(b), string(unicode.ReplacementChar)))
}
