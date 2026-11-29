package detect

import "testing"

func TestPrivateKey(t *testing.T) {
	r, _ := New(Options{})
	tests := []struct {
		name, in, want string
		count          int
	}{
		{"pkcs8", "k:\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\nabc=\n-----END PRIVATE KEY-----\nend",
			"k:\n[REDACTED:private_key]\nend", 1},
		{"rsa", "-----BEGIN RSA PRIVATE KEY-----\nxyz\n-----END RSA PRIVATE KEY-----",
			"[REDACTED:private_key]", 1},
		{"openssh", "-----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n-----END OPENSSH PRIVATE KEY-----",
			"[REDACTED:private_key]", 1},
		{"public key untouched", "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----",
			"-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----", 0},
		{"header only untouched", "-----BEGIN PRIVATE KEY----- truncated", "-----BEGIN PRIVATE KEY----- truncated", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, f := r.String(tc.in)
			if got != tc.want || f["private_key"] != tc.count {
				t.Errorf("got %q %v", got, f)
			}
		})
	}
}
