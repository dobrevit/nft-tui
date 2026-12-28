package model

import (
	"strings"
	"unicode"
)

// Names and comments come from the kernel, which stores whatever bytes
// the process that created them sent over netlink. nft's own parser
// keeps them tame, but anything else with CAP_NET_ADMIN in the
// namespace is free to embed newlines, `;`, or terminal escapes. These
// helpers are the boundary between that data and (a) the operator's
// terminal, (b) scripts we feed to `nft -f` as root.

// Printable drops control, formatting (bidi overrides, zero-width) and
// otherwise non-printable runes from s. Ordinary non-ASCII text
// survives, so comments in any language still read correctly.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}

// ValidIdent reports whether s can be written as a bare identifier in
// an nft script. Mirrors the `string` token of nft's scanner: a letter,
// `_` or `.`, followed by letters, digits and `/ - _ .`.
func ValidIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_', c == '.':
		case i > 0 && (c >= '0' && c <= '9' || c == '/' || c == '-'):
		default:
			return false
		}
	}
	return true
}
