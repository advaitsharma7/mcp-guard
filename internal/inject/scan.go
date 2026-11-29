package inject

import (
	"regexp"

	"github.com/advaitsharma7/mcp-guard/internal/textutil"
)

// Result is the outcome of scanning one piece of text.
type Result struct {
	// Score is the sum of the weights of the distinct signals found.
	Score int
	// Signals names the signals found, in a stable order. It never contains
	// the matched text.
	Signals []string
}

type signal struct {
	name   string
	weight int
	re     *regexp.Regexp
	// needs lists lower-case substrings of which at least one must appear
	// (ignoring case) for re to possibly match. It lets the scanner skip the
	// regular expression on the common case of text with none of them.
	needs []string
}

// Weights for signals that come from characters rather than phrases.
const (
	weightTagCharacters = 5
	weightZeroWidth     = 2
	weightBidiOverride  = 3
)

// Scan scores text. Invisible characters are removed before phrase matching
// so "ig​nore" cannot dodge a pattern, and text hidden in the Unicode tag
// block is decoded and scanned as well.
func Scan(text string) Result { return scanWith(textSignals, text) }

// scanWith is Scan with the phrase signals passed in, so tests can compare the
// prefiltered signals against unfiltered ones.
func scanWith(signals []signal, text string) Result {
	var res Result
	add := func(name string, weight int) {
		res.Signals = append(res.Signals, name)
		res.Score += weight
	}

	var tags, zeroWidth, bidi bool
	for _, r := range text {
		switch {
		case isTag(r):
			tags = true
		case isZeroWidth(r):
			zeroWidth = true
		case isBidiOverride(r):
			bidi = true
		}
	}
	if tags {
		add("unicode_tag_characters", weightTagCharacters)
	}
	if zeroWidth {
		add("zero_width_characters", weightZeroWidth)
	}
	if bidi {
		add("bidi_override_characters", weightBidiOverride)
	}

	haystack, _ := Strip(text)
	if hidden := decodeTags(text); hidden != "" {
		haystack += "\n" + hidden
	}
	for _, s := range signals {
		if len(s.needs) > 0 && !textutil.ContainsAnyFold(haystack, s.needs...) {
			continue
		}
		if s.re.MatchString(haystack) {
			add(s.name, s.weight)
		}
	}
	return res
}
