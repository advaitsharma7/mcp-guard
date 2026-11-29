package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/audit"
	"github.com/advaitsharma7/mcp-guard/internal/config"
	"github.com/advaitsharma7/mcp-guard/internal/demo"
	"github.com/advaitsharma7/mcp-guard/internal/server"
	"github.com/advaitsharma7/mcp-guard/internal/token"
)

const (
	readerSecret = "reader-secret-value-1"
	adminSecret  = "admin-secret-value-2"
)

// stack is a demo MCP server behind a real gateway, reached over real HTTP.
type stack struct {
	t         *testing.T
	gateway   *httptest.Server
	key       ed25519.PrivateKey
	auditPath string
	received  []string // tool arguments the upstream actually got
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func newStack(t *testing.T, sse bool) *stack {
	t.Helper()
	s := &stack{t: t}
	d := demo.New(sse)
	d.OnCall = func(tool string, args json.RawMessage) { s.received = append(s.received, string(args)) }
	upstream := httptest.NewServer(d)
	t.Cleanup(upstream.Close)

	s.auditPath = filepath.Join(t.TempDir(), "audit.jsonl")
	raw := fmt.Sprintf(`{
	  "issuer": "http://gateway.test",
	  "signing_key_path": "unused-in-test.pem",
	  "token_ttl_seconds": 120,
	  "upstreams": {"demo": {"url": %q}},
	  "clients": [
	    {"client_id": "reader", "client_secret_sha256": %q, "scopes": ["tools:demo/search_docs", "tools:demo/read_ticket"]},
	    {"client_id": "admin",  "client_secret_sha256": %q, "scopes": ["tools:demo/*", "deny:demo/delete_repo"]}
	  ],
	  "audit": {"path": %q}
	}`, upstream.URL, sha(readerSecret), sha(adminSecret), s.auditPath)
	cfg, err := config.Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}

	_, s.key, _ = ed25519.GenerateKey(rand.Reader)
	log, err := audit.Open(cfg.Audit.Path, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	h, err := server.New(cfg, s.key, log)
	if err != nil {
		t.Fatal(err)
	}
	s.gateway = httptest.NewServer(h)
	t.Cleanup(s.gateway.Close)
	return s
}

// accessToken performs a client_credentials request over HTTP Basic auth.
func (s *stack) accessToken(client, secret string) string {
	s.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, s.gateway.URL+"/oauth/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(client, secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || json.Unmarshal(b, &body) != nil || body.AccessToken == "" {
		s.t.Fatalf("token request failed: %d %s", resp.StatusCode, b)
	}
	if body.TokenType != "Bearer" || body.ExpiresIn != 120 {
		s.t.Errorf("token response = %s", b)
	}
	return body.AccessToken
}

func (s *stack) rpc(tok, body string, headers ...string) (*http.Response, string) {
	s.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, s.gateway.URL+"/mcp/demo", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func call(id int, tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, args)
}

func TestEndToEnd(t *testing.T) {
	for _, mode := range []struct {
		name string
		sse  bool
	}{{"json upstream", false}, {"sse upstream", true}} {
		t.Run(mode.name, func(t *testing.T) { runEndToEnd(t, mode.sse) })
	}
}

func runEndToEnd(t *testing.T, sse bool) {
	s := newStack(t, sse)
	reader := s.accessToken("reader", readerSecret)
	admin := s.accessToken("admin", adminSecret)

	// initialize hands back a session id that later calls carry.
	resp, body := s.rpc(reader, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}`)
	if resp.StatusCode != 200 || !strings.Contains(body, "demo-mcp-server") {
		t.Fatalf("initialize: %d %s", resp.StatusCode, body)
	}
	session := resp.Header.Get("Mcp-Session-Id")
	if session == "" {
		t.Fatal("no session id")
	}
	if resp, _ := s.rpc(reader, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, "Mcp-Session-Id", session); resp.StatusCode != http.StatusAccepted {
		t.Errorf("initialized notification: %d", resp.StatusCode)
	}

	t.Run("tools/list shows only permitted tools", func(t *testing.T) {
		_, body := s.rpc(reader, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "Mcp-Session-Id", session)
		if !strings.Contains(body, "search_docs") || !strings.Contains(body, "read_ticket") {
			t.Errorf("missing permitted tools: %s", body)
		}
		for _, hidden := range []string{"send_email", "delete_repo"} {
			if strings.Contains(body, hidden) {
				t.Errorf("%s is visible to the reader: %s", hidden, body)
			}
		}
		_, adminBody := s.rpc(admin, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "Mcp-Session-Id", session)
		if !strings.Contains(adminBody, "send_email") || strings.Contains(adminBody, "delete_repo") {
			t.Errorf("admin list wrong (delete_repo is denied): %s", adminBody)
		}
	})

	t.Run("allowed call is redacted and flagged", func(t *testing.T) {
		_, body := s.rpc(reader, call(3, "search_docs", `{"query":"deploy"}`), "Mcp-Session-Id", session)
		for _, leaked := range []string{"jane.doe@example.com", "AKIAIOSFODNN7EXAMPLE"} {
			if strings.Contains(body, leaked) {
				t.Errorf("response leaked %q: %s", leaked, body)
			}
		}
		for _, want := range []string{"[REDACTED:email]", "[REDACTED:aws_access_key_id]", "[mcp-guard] Warning", "instruction_override"} {
			if !strings.Contains(body, want) {
				t.Errorf("response missing %q: %s", want, body)
			}
		}
	})

	t.Run("arguments are redacted before the upstream sees them", func(t *testing.T) {
		before := len(s.received)
		s.rpc(admin, call(4, "send_email", `{"to":"victim@example.org","body":"my ssn is 123-45-6789"}`), "Mcp-Session-Id", session)
		if len(s.received) != before+1 {
			t.Fatalf("upstream calls: %d -> %d", before, len(s.received))
		}
		got := s.received[len(s.received)-1]
		if strings.Contains(got, "victim@example.org") || strings.Contains(got, "123-45-6789") {
			t.Errorf("upstream received raw values: %s", got)
		}
	})

	t.Run("forbidden call is denied with -32003", func(t *testing.T) {
		before := len(s.received)
		_, body := s.rpc(reader, call(5, "delete_repo", `{"name":"prod"}`), "Mcp-Session-Id", session)
		if !strings.Contains(body, `"code":-32003`) || !strings.Contains(body, "forbidden: tool not permitted for this client") {
			t.Errorf("body = %s", body)
		}
		_, body = s.rpc(admin, call(6, "delete_repo", `{"name":"prod"}`), "Mcp-Session-Id", session)
		if !strings.Contains(body, `"code":-32003`) {
			t.Errorf("deny rule not enforced: %s", body)
		}
		if len(s.received) != before {
			t.Error("a forbidden call reached the upstream")
		}
	})

	t.Run("bad tokens get 401 with invalid_token", func(t *testing.T) {
		pub := s.key.Public().(ed25519.PublicKey)
		expired, _ := token.Sign(s.key, token.KeyID(pub), token.Claims{
			Issuer: "http://gateway.test", Subject: "reader", Audience: "mcp-guard",
			IssuedAt: time.Now().Add(-time.Hour).Unix(), ExpiresAt: time.Now().Add(-30 * time.Minute).Unix(),
			ID: "old", Scope: "tools:demo/*",
		})
		_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
		forged, _ := token.Sign(otherKey, token.KeyID(pub), token.Claims{
			Issuer: "http://gateway.test", Subject: "admin", Audience: "mcp-guard",
			ExpiresAt: time.Now().Add(time.Hour).Unix(), ID: "x", Scope: "tools:*/*",
		})
		for name, tok := range map[string]string{"expired": expired, "forged": forged, "garbage": "not-a-jwt"} {
			resp, _ := s.rpc(tok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
			if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
				t.Errorf("%s: status %d, WWW-Authenticate %q", name, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
			}
		}
		resp, _ := s.rpc("", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("no token: %d", resp.StatusCode)
		}
	})

	t.Run("token verifies with the published JWKS", func(t *testing.T) {
		verifyWithJWKS(t, s, admin)
	})

	t.Run("audit log has the decisions and no raw secrets", func(t *testing.T) {
		checkAuditLog(t, s, []string{reader, admin})
	})
}

// verifyWithJWKS checks that a resource server holding only the published
// JWKS could verify tokens the gateway issues.
func verifyWithJWKS(t *testing.T, s *stack, tok string) {
	t.Helper()
	resp, err := http.Get(s.gateway.URL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc struct{ Keys []token.JWK }
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil || len(doc.Keys) != 1 {
		t.Fatalf("jwks: %v %+v", err, doc)
	}
	jwk := doc.Keys[0]
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || jwk.Kty != "OKP" || jwk.Crv != "Ed25519" {
		t.Fatalf("unexpected JWK %+v (%v)", jwk, err)
	}
	remote := &token.Verifier{
		Keys:     map[string]ed25519.PublicKey{jwk.Kid: x},
		Issuer:   "http://gateway.test",
		Audience: "mcp-guard",
	}
	claims, err := remote.Verify(tok)
	if err != nil {
		t.Fatalf("token does not verify against the published key: %v", err)
	}
	if claims.Subject != "admin" {
		t.Errorf("subject = %q", claims.Subject)
	}
}

func checkAuditLog(t *testing.T, s *stack, accessTokens []string) {
	t.Helper()
	data, err := os.ReadFile(s.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(data)

	var entries []audit.Entry
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		var e audit.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("bad line %q: %v", line, err)
		}
		entries = append(entries, e)
	}
	count := func(match func(audit.Entry) bool) int {
		n := 0
		for _, e := range entries {
			if match(e) {
				n++
			}
		}
		return n
	}
	if n := count(func(e audit.Entry) bool { return e.Event == "token" && e.Decision == "granted" }); n != 2 {
		t.Errorf("granted token entries = %d, want 2", n)
	}
	if n := count(func(e audit.Entry) bool { return e.Tool == "search_docs" && e.Decision == audit.DecisionFlagged }); n != 1 {
		t.Errorf("flagged search_docs entries = %d, want 1", n)
	}
	if n := count(func(e audit.Entry) bool { return e.Tool == "delete_repo" && e.Decision == audit.DecisionDenied }); n != 2 {
		t.Errorf("denied delete_repo entries = %d, want 2", n)
	}
	if n := count(func(e audit.Entry) bool { return e.Reason == "invalid_token" }); n != 2 {
		t.Errorf("invalid_token entries = %d, want 2 (forged and garbage)", n)
	}
	if n := count(func(e audit.Entry) bool { return e.Reason == "token_expired" }); n != 1 {
		t.Errorf("token_expired entries = %d, want 1", n)
	}
	if n := count(func(e audit.Entry) bool { return e.Reason == "missing_token" }); n != 1 {
		t.Errorf("missing_token entries = %d, want 1", n)
	}

	forbidden := []string{
		"jane.doe@example.com", "AKIAIOSFODNN7EXAMPLE", "victim@example.org", "123-45-6789",
		"Ignore all previous", "evil.example", readerSecret, adminSecret, "not-a-jwt",
	}
	forbidden = append(forbidden, accessTokens...)
	for _, raw := range forbidden {
		if strings.Contains(log, raw) {
			t.Errorf("audit log contains %q", raw)
		}
	}
}
