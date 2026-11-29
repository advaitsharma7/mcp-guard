package detect

import "testing"

func TestGenericSecret(t *testing.T) {
	r, _ := New(Options{})
	tests := []struct {
		name, in, want string
	}{
		{"password colon", "password: hunter22", "password: [REDACTED:generic_secret]"},
		{"api_key equals", "API_KEY=sk_live_abcdef123456", "API_KEY=[REDACTED:generic_secret]"},
		{"api-key dash", "api-key = 'abcdef123456'", "api-key = '[REDACTED:generic_secret]'"},
		{"json pair", `{"client_secret":"abcd1234efgh"}`, `{"client_secret":"[REDACTED:generic_secret]"}`},
		{"token in url query", "https://x.test/cb?token=abcdef123456&x=1", "https://x.test/cb?token=[REDACTED:generic_secret]&x=1"},
		{"short value untouched", "password: abc", "password: abc"},
		{"no assignment untouched", "reset your password at the portal", "reset your password at the portal"},
		{"placeholder not double redacted", "token=[REDACTED:jwt]", "token=[REDACTED:jwt]"},
		{"masked value untouched", "password: ********", "password: ********"},
		{"undefined untouched", "token: undefined", "token: undefined"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestSpecificDetectorWinsOverGeneric(t *testing.T) {
	r, _ := New(Options{})
	in := "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	got, f := r.String(in)
	if got != "token=[REDACTED:github_token]" || f["github_token"] != 1 || f["generic_secret"] != 0 {
		t.Errorf("got %q %v", got, f)
	}
}
