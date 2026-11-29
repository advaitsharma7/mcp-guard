package token

import (
	"strings"
	"testing"
)

// The last base64url character of a 64-byte signature carries two unused
// bits. A lenient decoder maps four spellings to one signature, which makes
// tokens malleable; Verify must accept only the canonical form.
func TestVerifyRejectsNonCanonicalSignatureEncoding(t *testing.T) {
	pub, priv := newKey(t)
	v := testVerifier(pub)
	tok, _ := Sign(priv, "k1", goodClaims())
	idx := strings.LastIndex(tok, ".")
	last := tok[len(tok)-1]
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	accepted := 0
	for _, c := range []byte(alphabet) {
		if c == last {
			continue
		}
		variant := tok[:len(tok)-1] + string(c)
		if _, err := v.Verify(variant); err == nil {
			accepted++
		}
	}
	if accepted != 0 {
		t.Errorf("%d non-canonical variants of the signature verified (sig starts at %d)", accepted, idx)
	}
}
