package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/config"
	"github.com/advaitsharma7/mcp-guard/internal/token"
)

type authFixture struct {
	cfg      *config.Config
	priv     ed25519.PrivateKey
	kid      string
	verifier *token.Verifier
	now      time.Time
}

func newAuthFixture(t *testing.T) *authFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &authFixture{
		cfg: &config.Config{
			Issuer: "http://gw", Audience: "mcp-guard",
			Clients: []config.Client{{ID: "agent", Scopes: []string{"tools:demo/*", "deny:demo/delete_repo"}}},
		},
		priv: priv, kid: token.KeyID(pub), now: time.Unix(1_800_000_000, 0),
	}
	f.verifier = &token.Verifier{
		Keys: map[string]ed25519.PublicKey{f.kid: pub}, Issuer: "http://gw", Audience: "mcp-guard",
		Now: func() time.Time { return f.now },
	}
	return f
}

func (f *authFixture) token(t *testing.T, mutate func(*token.Claims)) string {
	t.Helper()
	c := token.Claims{
		Issuer: "http://gw", Subject: "agent", Audience: "mcp-guard",
		IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(time.Minute).Unix(), ID: "j",
		Scope: "tools:demo/* deny:demo/delete_repo",
	}
	if mutate != nil {
		mutate(&c)
	}
	s, err := token.Sign(f.priv, f.kid, c)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func reqWithAuth(header string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/mcp/demo", nil)
	if header != "" {
		r.Header.Set("Authorization", header)
	}
	return r
}

func TestAuthenticateAcceptsValidToken(t *testing.T) {
	f := newAuthFixture(t)
	p, err := authenticate(reqWithAuth("Bearer "+f.token(t, nil)), f.verifier, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.ClientID != "agent" || !p.Scopes.Allows("demo", "search_docs") || p.Scopes.Allows("demo", "delete_repo") {
		t.Errorf("principal = %+v", p)
	}
}

func TestAuthenticateAcceptsLowercaseScheme(t *testing.T) {
	f := newAuthFixture(t)
	if _, err := authenticate(reqWithAuth("bearer "+f.token(t, nil)), f.verifier, f.cfg); err != nil {
		t.Errorf("scheme matching must be case-insensitive: %v", err)
	}
}

func TestAuthenticateRejections(t *testing.T) {
	f := newAuthFixture(t)
	good := f.token(t, nil)
	tests := []struct {
		name, header string
		wantNoCreds  bool
	}{
		{"missing header", "", true},
		{"basic scheme", "Basic dXNlcjpwYXNz", false},
		{"no token", "Bearer ", false},
		{"token only", good, false},
		{"garbage", "Bearer not.a.jwt", false},
		{"expired", "Bearer " + f.token(t, func(c *token.Claims) { c.ExpiresAt = f.now.Add(-time.Hour).Unix() }), false},
		{"wrong audience", "Bearer " + f.token(t, func(c *token.Claims) { c.Audience = "other" }), false},
		{"removed client", "Bearer " + f.token(t, func(c *token.Claims) { c.Subject = "ghost" }), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := authenticate(reqWithAuth(tc.header), f.verifier, f.cfg)
			if err == nil {
				t.Fatal("expected an error")
			}
			want := `Bearer error="invalid_token"`
			if tc.wantNoCreds {
				want = "Bearer"
			}
			if got := challenge(err); got != want {
				t.Errorf("challenge = %q, want %q", got, want)
			}
		})
	}
}

func TestTokenScopesAreNarrowedToCurrentClientConfig(t *testing.T) {
	f := newAuthFixture(t)
	// The token claims more than the client is configured for (for example a
	// scope removed from the config after the token was issued).
	tok := f.token(t, func(c *token.Claims) { c.Scope = "tools:demo/* tools:other/*" })
	p, err := authenticate(reqWithAuth("Bearer "+tok), f.verifier, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.Scopes.Allows("other", "x") || len(p.ScopeNames) != 1 {
		t.Errorf("scope not narrowed: %v", p.ScopeNames)
	}
}
