package detect

import "testing"

func TestJWT(t *testing.T) {
	r, _ := New(Options{})
	const tok = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhZ2VudCJ9.c2lnbmF0dXJlMTIzNDU2"
	tests := []struct {
		name, in, want string
	}{
		{"bare", tok, "[REDACTED:jwt]"},
		{"in header", "Authorization: Bearer " + tok, "Authorization: Bearer [REDACTED:jwt]"},
		{"in json text", `{"t":"` + tok + `"}`, `{"t":"[REDACTED:jwt]"}`},
		{"two segments untouched", "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhZ2VudCJ9", "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhZ2VudCJ9"},
		{"not eyJ prefix untouched", "abc.def.ghijklmnop", "abc.def.ghijklmnop"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
