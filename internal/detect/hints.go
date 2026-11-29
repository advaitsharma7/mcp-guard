package detect

import (
	"strings"

	"github.com/advaitsharma7/mcp-guard/internal/textutil"
)

// The helpers below build Detector.Hint functions. Go's regexp engine scans
// every byte of the input for every pattern, which dominates the cost on
// ordinary text, while most inputs contain none of what a detector looks for.
// Each hint is a necessary condition only, so it can skip a detector but never
// change what a detector finds.

// hasAny reports whether s contains any of subs.
func hasAny(subs ...string) func(string) bool {
	return func(s string) bool {
		for _, sub := range subs {
			if strings.Contains(s, sub) {
				return true
			}
		}
		return false
	}
}

// hasAnyFold is hasAny for lower-case ASCII substrings, ignoring case.
func hasAnyFold(subs ...string) func(string) bool {
	return func(s string) bool { return textutil.ContainsAnyFold(s, subs...) }
}

// atLeastDigits reports whether s has at least n ASCII digits.
func atLeastDigits(n int) func(string) bool {
	return func(s string) bool {
		count := 0
		for i := 0; i < len(s); i++ {
			if s[i] >= '0' && s[i] <= '9' {
				if count++; count >= n {
					return true
				}
			}
		}
		return false
	}
}

// all combines hints; every one must hold.
func all(hints ...func(string) bool) func(string) bool {
	return func(s string) bool {
		for _, h := range hints {
			if !h(s) {
				return false
			}
		}
		return true
	}
}
