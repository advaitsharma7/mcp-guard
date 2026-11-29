package token

import (
	"crypto/ed25519"
	"testing"
	"time"
)

var testNow = time.Unix(1_800_000_000, 0)

func testVerifier(pub ed25519.PublicKey) *Verifier {
	return &Verifier{
		Keys:     map[string]ed25519.PublicKey{"k1": pub},
		Issuer:   "http://gw",
		Audience: "mcp-guard",
		Now:      func() time.Time { return testNow },
	}
}

func goodClaims() Claims {
	return Claims{
		Issuer: "http://gw", Subject: "agent", Audience: "mcp-guard",
		IssuedAt: testNow.Unix(), ExpiresAt: testNow.Add(5 * time.Minute).Unix(),
		ID: "j", Scope: "tools:demo/*",
	}
}

func TestVerifyRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	want := goodClaims()
	tok, err := Sign(priv, "k1", want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := testVerifier(pub).Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if *got != want {
		t.Errorf("claims = %+v, want %+v", *got, want)
	}
}
