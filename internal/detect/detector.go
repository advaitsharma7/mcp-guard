package detect

import (
	"regexp"
	"strings"
)

// Detector is one named redaction rule.
type Detector struct {
	// Name identifies the detector in config, findings and placeholders.
	Name string
	// Pattern matches candidate text.
	Pattern *regexp.Regexp
	// ValueGroup, when positive, limits replacement to that capture group so
	// the surrounding key (for example "password:") stays readable.
	ValueGroup int
	// Validate, when set, must accept the text that would be replaced.
	Validate func(string) bool
	// DefaultOn is false for detectors that are too noisy to enable blindly.
	DefaultOn bool
	// Hint is a cheap necessary condition: when it returns false the Pattern
	// cannot match, so the regular expression is skipped. It must never return
	// false for text the Pattern would match.
	Hint func(string) bool
}

// Placeholder is the replacement text for a match of the named detector.
func Placeholder(name string) string { return "[REDACTED:" + name + "]" }

const placeholderPrefix = "[REDACTED:"

// Findings counts redactions per detector name.
type Findings map[string]int

// Merge adds the counts in other to f. f must be non-nil.
func (f Findings) Merge(other Findings) {
	for name, n := range other {
		f[name] += n
	}
}

// Total is the number of redactions across all detectors.
func (f Findings) Total() int {
	total := 0
	for _, n := range f {
		total += n
	}
	return total
}

// apply redacts every accepted match in s and reports how many it replaced.
func (d *Detector) apply(s string) (string, int) {
	if d.Hint != nil && !d.Hint(s) {
		return s, 0
	}
	locs := d.Pattern.FindAllStringSubmatchIndex(s, -1)
	if len(locs) == 0 {
		return s, 0
	}
	var b strings.Builder
	last, n := 0, 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if d.ValueGroup > 0 {
			start, end = loc[2*d.ValueGroup], loc[2*d.ValueGroup+1]
			if start < 0 {
				continue
			}
		}
		if d.Validate != nil && !d.Validate(s[start:end]) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(Placeholder(d.Name))
		last = end
		n++
	}
	if n == 0 {
		return s, 0
	}
	b.WriteString(s[last:])
	return b.String(), n
}
