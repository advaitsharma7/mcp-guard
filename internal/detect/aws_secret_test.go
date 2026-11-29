package detect

import "testing"

func TestAWSSecretKey(t *testing.T) {
	r, _ := New(Options{})
	const secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	tests := []struct {
		name, in, want string
	}{
		{"env style", "AWS_SECRET_ACCESS_KEY=" + secret, "AWS_SECRET_ACCESS_KEY=[REDACTED:aws_secret_key]"},
		{"json style", `"aws_secret": "` + secret + `"`, `"aws_secret": "[REDACTED:aws_secret_key]"`},
		{"colon style", "aws_secret_key: " + secret, "aws_secret_key: [REDACTED:aws_secret_key]"},
		{"40 chars without the label untouched", "checksum=" + secret, "checksum=" + secret},
		{"wrong length falls through to generic", "aws_secret=abc123", "aws_secret=[REDACTED:generic_secret]"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
