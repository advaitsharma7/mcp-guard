package detect

import "testing"

func TestAWSAccessKeyID(t *testing.T) {
	r, _ := New(Options{})
	tests := []struct {
		name, in, want string
	}{
		{"long term", "AKIAIOSFODNN7EXAMPLE", "[REDACTED:aws_access_key_id]"},
		{"temporary", "key=ASIAIOSFODNN7EXAMPLE;", "key=[REDACTED:aws_access_key_id];"},
		{"too short untouched", "AKIAIOSFODNN7EXAMP", "AKIAIOSFODNN7EXAMP"},
		{"too long untouched", "AKIAIOSFODNN7EXAMPLE12", "AKIAIOSFODNN7EXAMPLE12"},
		{"lowercase untouched", "akiaiosfodnn7example", "akiaiosfodnn7example"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
