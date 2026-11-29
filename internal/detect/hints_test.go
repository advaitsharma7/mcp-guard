package detect

import (
	"strings"
	"testing"
)

func TestIndexFold(t *testing.T) {
	tests := []struct {
		s, sub string
		want   int
	}{
		{"hello AWS world", "aws", 6},
		{"Aws", "aws", 0},
		{"no match here", "aws", -1},
		{"", "aws", -1},
		{"aw", "aws", -1},
		{"xxPassWord", "password", 2},
	}
	for _, tc := range tests {
		if got := indexFold(tc.s, tc.sub); got != tc.want {
			t.Errorf("indexFold(%q,%q) = %d, want %d", tc.s, tc.sub, got, tc.want)
		}
	}
}

func TestAtLeastDigits(t *testing.T) {
	h := atLeastDigits(3)
	for in, want := range map[string]bool{"": false, "12": false, "1a2b": false, "123": true, "a1b2c3": true} {
		if h(in) != want {
			t.Errorf("atLeastDigits(3)(%q) = %v", in, h(in))
		}
	}
}

// withoutHints returns a Redactor with every prefilter removed.
func withoutHints(r *Redactor) *Redactor {
	out := &Redactor{keyed: r.keyed}
	for _, d := range r.active {
		d.Hint = nil
		out.active = append(out.active, d)
	}
	return out
}

// TestHintsNeverChangeResults is a differential test: the prefilters are an
// optimisation only, so output must match a redactor without them.
func TestHintsNeverChangeResults(t *testing.T) {
	fast, err := New(Options{Enable: []string{"ipv4"}})
	if err != nil {
		t.Fatal(err)
	}
	slow := withoutHints(fast)
	corpus := []string{
		"", "plain text only", "mail jane@example.com", "AKIAIOSFODNN7EXAMPLE", "ASIAIOSFODNN7EXAMPLE",
		"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aws_secret=abc123",
		"ghp_" + strings.Repeat("a1B2", 9), "github_pat_" + strings.Repeat("A1", 15), "gho_" + strings.Repeat("z", 36),
		"xoxb-1234567890-abcdefghij", "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhZ2VudCJ9.c2lnbmF0dXJlMTIzNDU2",
		"-----BEGIN RSA PRIVATE KEY-----\nxyz\n-----END RSA PRIVATE KEY-----",
		"4111 1111 1111 1111", "4111111111111111", "3782 822463 10005", "123-45-6789", "415-555-0132", "(415) 555-0132",
		"+1 415 555 0132", "10.0.0.12", "203.0.113.7", "PASSWORD: hunter22", "Api-Key = 'abcdef123456'", "TOKEN=abcdef123456",
		"mixed jane@example.com 4111 1111 1111 1111 123-45-6789 10.0.0.1 token=abcdef123456",
		"1.2.3", "12-34", "digits 123456789 only", "a@b", "key", "secret:", "xo", "gh_", "AKIA",
	}
	for _, in := range corpus {
		gotFast, fFast := fast.String(in)
		gotSlow, fSlow := slow.String(in)
		if gotFast != gotSlow || fFast.Total() != fSlow.Total() {
			t.Errorf("hints changed the result for %q:\n fast %q %v\n slow %q %v", in, gotFast, fFast, gotSlow, fSlow)
		}
	}
}

func FuzzHintsMatchUnfiltered(f *testing.F) {
	for _, seed := range []string{"jane@example.com", "4111 1111 1111 1111", "token=abcdef123456", "10.0.0.1", "ghp_" + strings.Repeat("a", 36)} {
		f.Add(seed)
	}
	fast, _ := New(Options{Enable: []string{"ipv4"}})
	slow := withoutHints(fast)
	f.Fuzz(func(t *testing.T, in string) {
		a, _ := fast.String(in)
		b, _ := slow.String(in)
		if a != b {
			t.Fatalf("hints changed the result for %q:\n fast %q\n slow %q", in, a, b)
		}
	})
}
