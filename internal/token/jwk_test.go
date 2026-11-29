package token

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func TestKeyIDMatchesRFC7638Construction(t *testing.T) {
	// Test vector from RFC 8037 appendix A: the example Ed25519 public key
	// and its JWK thumbprint.
	x, _ := b64.DecodeString("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
	pub := ed25519.PublicKey(x)
	if got := KeyID(pub); got != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Errorf("KeyID = %s", got)
	}
}

func TestPublicJWKShape(t *testing.T) {
	pub, _ := newKey(t)
	jwk := PublicJWK(pub)
	raw, _ := json.Marshal(jwk)
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["kty"] != "OKP" || m["crv"] != "Ed25519" || m["use"] != "sig" || m["alg"] != "EdDSA" {
		t.Errorf("jwk = %v", m)
	}
	if m["kid"] != KeyID(pub) {
		t.Error("kid does not match KeyID")
	}
	decoded, err := b64.DecodeString(m["x"])
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		t.Errorf("x is not a base64url Ed25519 public key: %v", err)
	}
}
