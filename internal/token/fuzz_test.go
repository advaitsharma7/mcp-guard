package token

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

// FuzzVerify feeds arbitrary strings to Verify. It must never panic, and
// nothing but a genuinely signed token may verify.
func FuzzVerify(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	good, _ := Sign(priv, "k1", goodClaims())
	for _, seed := range []string{"", ".", "..", "a.b.c", good, good + "x", strings.ToUpper(good), strings.Replace(good, ".", "..", 1)} {
		f.Add(seed)
	}
	v := testVerifier(pub)
	f.Fuzz(func(t *testing.T, in string) {
		if _, err := v.Verify(in); err == nil && in != good {
			t.Fatalf("accepted a token that was not issued: %q", in)
		}
	})
}
