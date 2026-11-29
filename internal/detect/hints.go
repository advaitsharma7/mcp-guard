package detect

import "strings"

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

// hasAnyFold is hasAny for ASCII substrings, ignoring case.
func hasAnyFold(subs ...string) func(string) bool {
	return func(s string) bool {
		for _, sub := range subs {
			if indexFold(s, sub) >= 0 {
				return true
			}
		}
		return false
	}
}

// indexFold returns the index of the first ASCII case-insensitive occurrence of
// sub (which must be lower case) in s, or -1, without allocating.
func indexFold(s, sub string) int {
	n := len(sub)
	for i := 0; i+n <= len(s); i++ {
		j := 0
		for ; j < n; j++ {
			c := s[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != sub[j] {
				break
			}
		}
		if j == n {
			return i
		}
	}
	return -1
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
