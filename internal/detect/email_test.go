package detect

import "testing"

func TestEmail(t *testing.T) {
	r, _ := New(Options{})
	tests := []struct {
		name, in, want string
	}{
		{"plain", "mail jane.doe@example.com now", "mail [REDACTED:email] now"},
		{"plus tag", "a+b@mail.example.co.uk", "[REDACTED:email]"},
		{"two in one string", "a@x.io, b@y.io", "[REDACTED:email], [REDACTED:email]"},
		{"in angle brackets", "Jane <jane@example.com>", "Jane <[REDACTED:email]>"},
		{"at sign without domain untouched", "ping @jane about it", "ping @jane about it"},
		{"no tld untouched", "user@localhost", "user@localhost"},
		{"handle untouched", "@advaitsharma7", "@advaitsharma7"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
