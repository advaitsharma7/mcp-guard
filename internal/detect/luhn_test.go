package detect

import "testing"

func TestLuhn(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"4111111111111111", true},
		{"5500005555555559", true},
		{"378282246310005", true},
		{"4111111111111112", false},
		{"1234567812345678", false},
		{"", false},
		{"41111111x1111111", false},
	}
	for _, tc := range tests {
		if got := luhn(tc.in); got != tc.want {
			t.Errorf("luhn(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
