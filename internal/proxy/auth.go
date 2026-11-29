package proxy

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/advaitsharma7/mcp-guard/internal/config"
	"github.com/advaitsharma7/mcp-guard/internal/scope"
	"github.com/advaitsharma7/mcp-guard/internal/token"
)

// principal is an authenticated caller and what it may do.
type principal struct {
	ClientID string
	Client   config.Client
	// Scopes are the token's scopes narrowed to what the client's config still
	// grants, so removing a scope from the config takes effect immediately
	// rather than when outstanding tokens expire.
	Scopes *scope.Set
	// ScopeNames are those scopes as strings, for audit.
	ScopeNames []string
}

var errNoCredentials = errors.New("no bearer token")

// bearerToken extracts the token from an "Authorization: Bearer ..." header.
func bearerToken(r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", errNoCredentials
	}
	scheme, tok, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(tok) == "" {
		return "", errors.New("authorization header is not a bearer token")
	}
	return strings.TrimSpace(tok), nil
}

// authenticate verifies the request's token and resolves the caller.
func authenticate(r *http.Request, v *token.Verifier, cfg *config.Config) (*principal, error) {
	raw, err := bearerToken(r)
	if err != nil {
		return nil, err
	}
	claims, err := v.Verify(raw)
	if err != nil {
		return nil, err
	}
	client, ok := cfg.Client(claims.Subject)
	if !ok {
		return nil, errors.New("token subject is not a configured client")
	}
	var granted []string
	for _, sc := range claims.Scopes() {
		if slices.Contains(client.Scopes, sc) {
			granted = append(granted, sc)
		}
	}
	set, err := scope.NewSet(granted)
	if err != nil {
		return nil, err
	}
	return &principal{ClientID: client.ID, Client: client, Scopes: set, ScopeNames: granted}, nil
}

// challenge is the WWW-Authenticate value for a failed authentication
// (RFC 6750 section 3). A request with no credentials gets no error code.
func challenge(err error) string {
	if errors.Is(err, errNoCredentials) {
		return "Bearer"
	}
	return `Bearer error="invalid_token"`
}
