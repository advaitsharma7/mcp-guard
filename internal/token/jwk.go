package token

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
)

// JWK is a public Ed25519 key in JSON Web Key form (RFC 8037).
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
}

// KeyID is the RFC 7638 thumbprint of the public key: the SHA-256 of its
// canonical JWK, base64url encoded. The same key always has the same kid.
func KeyID(pub ed25519.PublicKey) string {
	// RFC 7638 requires the required members only, in lexicographic order.
	canonical, _ := json.Marshal(struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
	}{"Ed25519", "OKP", b64.EncodeToString(pub)})
	sum := sha256.Sum256(canonical)
	return b64.EncodeToString(sum[:])
}

// PublicJWK describes pub for publication in a JWKS document.
func PublicJWK(pub ed25519.PublicKey) JWK {
	return JWK{
		Kty: "OKP",
		Crv: "Ed25519",
		X:   b64.EncodeToString(pub),
		Kid: KeyID(pub),
		Use: "sig",
		Alg: algEdDSA,
	}
}
