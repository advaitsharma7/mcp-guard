package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestSignProducesThreeSegmentsWithExpectedHeader(t *testing.T) {
	pub, priv := newKey(t)
	claims := Claims{Issuer: "iss", Subject: "agent", Audience: "gw", IssuedAt: 100, ExpiresAt: 200, ID: "j1", Scope: "tools:a/* tools:b/x"}
	tok, err := Sign(priv, "kid-1", claims)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("got %d segments", len(parts))
	}
	rawHeader, _ := b64.DecodeString(parts[0])
	var h header
	if err := json.Unmarshal(rawHeader, &h); err != nil {
		t.Fatal(err)
	}
	if h != (header{Alg: "EdDSA", Typ: "at+jwt", Kid: "kid-1"}) {
		t.Errorf("header = %+v", h)
	}
	sig, _ := b64.DecodeString(parts[2])
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		t.Error("signature does not verify against the public key")
	}
	rawClaims, _ := b64.DecodeString(parts[1])
	var got Claims
	if err := json.Unmarshal(rawClaims, &got); err != nil || got != claims {
		t.Errorf("claims = %+v (%v)", got, err)
	}
}

func TestClaimsScopes(t *testing.T) {
	c := Claims{Scope: "tools:a/*  deny:a/x\ttools:b/y"}
	if got := c.Scopes(); len(got) != 3 || got[1] != "deny:a/x" {
		t.Errorf("scopes = %v", got)
	}
	if (&Claims{}).Scopes() != nil && len((&Claims{}).Scopes()) != 0 {
		t.Error("empty scope should give no scopes")
	}
}
