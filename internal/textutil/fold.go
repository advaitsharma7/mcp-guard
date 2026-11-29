// Package textutil holds small string helpers shared by the scanners.
package textutil

// IndexFold returns the index of the first ASCII case-insensitive occurrence
// of sub in s, or -1. sub must already be lower case. It does not allocate,
// which matters because it runs on every response the gateway scans.
func IndexFold(s, sub string) int {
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

// ContainsAnyFold reports whether s contains any of subs (lower case),
// ignoring ASCII case.
func ContainsAnyFold(s string, subs ...string) bool {
	for _, sub := range subs {
		if IndexFold(s, sub) >= 0 {
			return true
		}
	}
	return false
}
