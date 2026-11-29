package detect

import (
	"strings"
	"testing"
)

func TestGitHubToken(t *testing.T) {
	r, _ := New(Options{})
	body := strings.Repeat("a1B2", 9) // 36 characters
	tests := []struct {
		name, in, want string
	}{
		{"personal", "token ghp_" + body, "token [REDACTED:github_token]"},
		{"oauth", "gho_" + body, "[REDACTED:github_token]"},
		{"server to server", "ghs_" + body, "[REDACTED:github_token]"},
		{"fine grained", "github_pat_" + strings.Repeat("A1", 15), "[REDACTED:github_token]"},
		{"too short untouched", "ghp_short", "ghp_short"},
		{"wrong prefix untouched", "ghx_" + body, "ghx_" + body},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
