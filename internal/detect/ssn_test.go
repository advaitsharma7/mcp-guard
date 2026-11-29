package detect

import "testing"

func TestUSSSN(t *testing.T) {
	r, _ := New(Options{})
	tests := []struct {
		name, in, want string
	}{
		{"plain", "SSN 123-45-6789.", "SSN [REDACTED:us_ssn]."},
		{"area 000 untouched", "000-12-3456", "000-12-3456"},
		{"area 666 untouched", "666-12-3456", "666-12-3456"},
		{"area 9xx untouched", "923-12-3456", "923-12-3456"},
		{"group 00 untouched", "123-00-6789", "123-00-6789"},
		{"serial 0000 untouched", "123-45-0000", "123-45-0000"},
		{"no dashes untouched", "123456789", "123456789"},
		{"longer dashed number untouched", "1123-45-67890", "1123-45-67890"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
