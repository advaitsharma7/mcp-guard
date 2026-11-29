package detect

import "testing"

func TestSlackToken(t *testing.T) {
	r, _ := New(Options{})
	tests := []struct {
		name, in, want string
	}{
		{"bot", "xoxb-1234567890-abcdefghij", "[REDACTED:slack_token]"},
		{"user", "use xoxp-1234567890-1234567890-abcdef now", "use [REDACTED:slack_token] now"},
		{"app", "xoxa-2-1234567890-abc", "[REDACTED:slack_token]"},
		{"unknown kind untouched", "xoxz-1234567890-abcdefghij", "xoxz-1234567890-abcdefghij"},
		{"too short untouched", "xoxb-123", "xoxb-123"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
