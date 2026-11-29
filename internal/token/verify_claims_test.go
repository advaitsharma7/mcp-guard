package token

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

func TestVerifyClaimChecks(t *testing.T) {
	pub, priv := newKey(t)
	v := testVerifier(pub)
	tests := []struct {
		name   string
		mutate func(*Claims)
		want   error
	}{
		{"valid", func(c *Claims) {}, nil},
		{"expired", func(c *Claims) { c.ExpiresAt = testNow.Add(-time.Minute).Unix() }, ErrExpired},
		{"expired within skew", func(c *Claims) { c.ExpiresAt = testNow.Add(-10 * time.Second).Unix() }, nil},
		{"expired just outside skew", func(c *Claims) { c.ExpiresAt = testNow.Add(-31 * time.Second).Unix() }, ErrExpired},
		{"missing exp", func(c *Claims) { c.ExpiresAt = 0 }, ErrMalformed},
		{"not yet valid", func(c *Claims) { c.NotBefore = testNow.Add(time.Hour).Unix() }, ErrNotYetValid},
		{"nbf within skew", func(c *Claims) { c.NotBefore = testNow.Add(10 * time.Second).Unix() }, nil},
		{"wrong audience", func(c *Claims) { c.Audience = "other-gateway" }, ErrAudience},
		{"empty audience", func(c *Claims) { c.Audience = "" }, ErrAudience},
		{"wrong issuer", func(c *Claims) { c.Issuer = "http://evil" }, ErrIssuer},
		{"missing subject", func(c *Claims) { c.Subject = "" }, ErrMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := goodClaims()
			tc.mutate(&c)
			tok, err := Sign(priv, "k1", c)
			if err != nil {
				t.Fatal(err)
			}
			_, err = v.Verify(tok)
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyUsesWallClockWhenNowUnset(t *testing.T) {
	pub, priv := newKey(t)
	v := &Verifier{Keys: map[string]ed25519.PublicKey{"k1": pub}, Issuer: "http://gw", Audience: "mcp-guard"}
	c := goodClaims()
	c.ExpiresAt = time.Now().Add(time.Minute).Unix()
	tok, _ := Sign(priv, "k1", c)
	if _, err := v.Verify(tok); err != nil {
		t.Errorf("fresh token rejected: %v", err)
	}
	c.ExpiresAt = time.Now().Add(-time.Hour).Unix()
	tok, _ = Sign(priv, "k1", c)
	if _, err := v.Verify(tok); !errors.Is(err, ErrExpired) {
		t.Errorf("stale token: %v", err)
	}
}
