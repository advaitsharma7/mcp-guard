package token

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func hashOf(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func TestSecretMatches(t *testing.T) {
	good := hashOf("s3cret")
	tests := []struct {
		name   string
		known  bool
		hash   string
		secret string
		want   bool
	}{
		{"correct", true, good, "s3cret", true},
		{"wrong secret", true, good, "S3cret", false},
		{"empty secret", true, good, "", false},
		{"unknown client even with matching zero-ish input", false, good, "s3cret", false},
		{"corrupt stored hash", true, "zz", "s3cret", false},
	}
	for _, tc := range tests {
		if got := secretMatches(tc.known, tc.hash, tc.secret); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNewJTIIsUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := newJTI()
		if len(id) != 32 || seen[id] {
			t.Fatalf("bad or duplicate jti %q", id)
		}
		seen[id] = true
	}
}
