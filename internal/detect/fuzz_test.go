package detect

import (
	"strings"
	"testing"
)

// FuzzRedact checks that arbitrary input never panics and that redacting is
// idempotent: a second pass over already-redacted text finds nothing new.
func FuzzRedact(f *testing.F) {
	for _, seed := range []string{
		"",
		"jane@example.com",
		"password: hunter22 token=abcdef123456",
		"4111 1111 1111 1111 123-45-6789 415-555-0132",
		"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
		"[REDACTED:email] [REDACTED:",
		strings.Repeat("9", 40),
	} {
		f.Add(seed)
	}
	r, err := New(Options{Enable: []string{"ipv4"}})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, in string) {
		once, _ := r.String(in)
		twice, again := r.String(once)
		if twice != once || again.Total() != 0 {
			t.Fatalf("not idempotent:\n in:    %q\n once:  %q\n twice: %q", in, once, twice)
		}
	})
}
