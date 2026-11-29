package token

import "strings"

// Claims are the JWT claims of an access token.
type Claims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"` // the client_id
	Audience  string `json:"aud"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf,omitempty"`
	ExpiresAt int64  `json:"exp"`
	ID        string `json:"jti"`
	Scope     string `json:"scope"` // space-delimited, RFC 6749 section 3.3
}

// Scopes splits the space-delimited scope claim.
func (c *Claims) Scopes() []string { return strings.Fields(c.Scope) }
