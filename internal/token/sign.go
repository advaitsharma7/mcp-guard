package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

const (
	algEdDSA = "EdDSA"
	typJWT   = "at+jwt" // RFC 9068 access token media type
)

var (
	b64 = base64.RawURLEncoding
	// b64strict rejects encodings whose unused trailing bits are non-zero, so
	// a segment has exactly one valid spelling.
	b64strict = base64.RawURLEncoding.Strict()
)

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Sign returns a compact JWT for claims, signed with priv.
func Sign(priv ed25519.PrivateKey, kid string, claims Claims) (string, error) {
	h, err := json.Marshal(header{Alg: algEdDSA, Typ: typJWT, Kid: kid})
	if err != nil {
		return "", fmt.Errorf("encode header: %w", err)
	}
	p, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encode claims: %w", err)
	}
	signingInput := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + b64.EncodeToString(sig), nil
}
