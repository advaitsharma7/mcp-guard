// Package token issues and verifies the short-lived OAuth 2.0 access tokens
// mcp-guard uses.
//
// Tokens are JWTs signed with Ed25519 (alg "EdDSA", RFC 8037). The JWT
// encoding and verification are written out here rather than imported: the
// format is small, and doing it directly keeps the accepted algorithm fixed to
// exactly one value instead of trusting the token header to choose.
package token
