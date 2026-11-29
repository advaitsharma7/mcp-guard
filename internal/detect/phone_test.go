package detect

import "testing"

func TestUSPhone(t *testing.T) {
	r, _ := New(Options{})
	tests := []struct {
		name, in, want string
	}{
		{"dashes", "call 415-555-0132 today", "call [REDACTED:us_phone] today"},
		{"parens", "(415) 555-0132", "[REDACTED:us_phone]"},
		{"dots", "415.555.0132", "[REDACTED:us_phone]"},
		{"country code", "+1 415 555 0132", "[REDACTED:us_phone]"},
		{"area code starting with 1 untouched", "115-555-0132", "115-555-0132"},
		{"exchange starting with 0 untouched", "415-055-0132", "415-055-0132"},
		{"bare ten digits untouched", "4155550132", "4155550132"},
		{"ssn shape left to the ssn detector", "123-45-6789", "[REDACTED:us_ssn]"},
		{"date untouched", "2026-11-28", "2026-11-28"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
