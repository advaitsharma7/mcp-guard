package token

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Verification failures. Callers can test for them with errors.Is; the proxy
// maps all of them to the same invalid_token response.
var (
	ErrMalformed   = errors.New("malformed token")
	ErrAlgorithm   = errors.New("unsupported token algorithm")
	ErrUnknownKey  = errors.New("unknown signing key")
	ErrSignature   = errors.New("invalid signature")
	ErrExpired     = errors.New("token expired")
	ErrNotYetValid = errors.New("token not yet valid")
	ErrIssuer      = errors.New("wrong issuer")
	ErrAudience    = errors.New("wrong audience")
)

// DefaultSkew is the clock skew tolerated on exp and nbf.
const DefaultSkew = 30 * time.Second

// Verifier checks access tokens against a fixed set of public keys.
type Verifier struct {
	Keys     map[string]ed25519.PublicKey // by kid
	Issuer   string
	Audience string
	Skew     time.Duration
	Now      func() time.Time // defaults to time.Now
}

// Verify checks structure, algorithm, signature and claims, and returns the
// claims of a valid token. The algorithm is fixed to EdDSA: the header's alg
// is checked against it, never used to pick a verification method, so "none"
// and HMAC tokens (including the public-key-as-HMAC-secret trick) are refused.
func (v *Verifier) Verify(raw string) (*Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 segments", ErrMalformed)
	}
	var h header
	if err := decodeSegment(parts[0], &h); err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	if h.Alg != algEdDSA {
		return nil, fmt.Errorf("%w: %q", ErrAlgorithm, h.Alg)
	}
	if h.Typ != typJWT {
		return nil, fmt.Errorf("%w: typ %q", ErrMalformed, h.Typ)
	}
	pub, ok := v.Keys[h.Kid]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKey, h.Kid)
	}
	sig, err := b64strict.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: signature encoding", ErrMalformed)
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ErrSignature
	}

	var c Claims
	if err := decodeSegment(parts[1], &c); err != nil {
		return nil, fmt.Errorf("%w: claims: %v", ErrMalformed, err)
	}
	if err := v.checkClaims(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (v *Verifier) checkClaims(c *Claims) error {
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	skew := v.Skew
	if skew == 0 {
		skew = DefaultSkew
	}
	t := now()
	switch {
	case c.ExpiresAt == 0:
		return fmt.Errorf("%w: no exp claim", ErrMalformed)
	case t.After(time.Unix(c.ExpiresAt, 0).Add(skew)):
		return ErrExpired
	case c.NotBefore != 0 && t.Before(time.Unix(c.NotBefore, 0).Add(-skew)):
		return ErrNotYetValid
	case c.Issuer != v.Issuer:
		return ErrIssuer
	case c.Audience != v.Audience:
		return ErrAudience
	case c.Subject == "":
		return fmt.Errorf("%w: no sub claim", ErrMalformed)
	}
	return nil
}

// decodeSegment decodes one base64url JSON segment, rejecting unknown trailing
// data so a segment has exactly one meaning.
func decodeSegment(seg string, v any) error {
	data, err := b64strict.DecodeString(seg)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}
