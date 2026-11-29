package inject

import "strings"

// isTag reports Unicode tag characters (U+E0000-U+E007F). They render as
// nothing but can encode ASCII, which makes them a known smuggling channel.
func isTag(r rune) bool { return r >= 0xE0000 && r <= 0xE007F }

// isZeroWidth reports zero-width space, word joiner and the byte order mark.
// U+200C/U+200D are deliberately excluded: emoji sequences and several
// scripts need them.
func isZeroWidth(r rune) bool { return r == 0x200B || r == 0x2060 || r == 0xFEFF }

// isBidiOverride reports bidirectional embedding, override and isolate
// controls, which can make text display differently from its logical order.
// U+200E/U+200F (plain direction marks) are left alone for RTL text.
func isBidiOverride(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

func isInvisible(r rune) bool { return isTag(r) || isZeroWidth(r) || isBidiOverride(r) }

// Strip removes tag, zero-width and bidi-override characters and returns the
// cleaned text and how many characters it removed.
func Strip(s string) (string, int) {
	removed := 0
	cleaned := strings.Map(func(r rune) rune {
		if isInvisible(r) {
			removed++
			return -1
		}
		return r
	}, s)
	return cleaned, removed
}

// decodeTags turns tag-block characters back into the ASCII they encode, so
// hidden text can be scanned like visible text.
func decodeTags(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0xE0020 && r <= 0xE007E {
			b.WriteRune(r - 0xE0000)
		}
	}
	return b.String()
}
