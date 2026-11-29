package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/advaitsharma7/mcp-guard/internal/audit"
	"github.com/advaitsharma7/mcp-guard/internal/config"
)

func testConfig() *config.Config {
	sum := sha256.Sum256([]byte("s3cret"))
	return &config.Config{
		Issuer: "http://gw.test", Audience: "mcp-guard", TokenTTLSeconds: 300, MaxBodyBytes: 1 << 20,
		UpstreamTimeoutSeconds: 5,
		Upstreams:              map[string]config.Upstream{"demo": {URL: "http://127.0.0.1:1/mcp"}},
		Clients: []config.Client{{
			ID: "agent", SecretSHA256: hex.EncodeToString(sum[:]), Scopes: []string{"tools:demo/*"},
		}},
		Injection: config.Injection{Mode: "flag", Threshold: 5},
	}
}

func newTestServer(t *testing.T, cfg *config.Config) (*httptest.Server, *bytes.Buffer) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	var log bytes.Buffer
	h, err := New(cfg, key, audit.NewLogger(&log))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, &log
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestHealthzAndDiscoveryEndpoints(t *testing.T) {
	srv, _ := newTestServer(t, testConfig())
	if code, body := get(t, srv.URL+"/healthz"); code != 200 || strings.TrimSpace(body) != "ok" {
		t.Errorf("healthz: %d %q", code, body)
	}
	if code, body := get(t, srv.URL+"/.well-known/jwks.json"); code != 200 || !strings.Contains(body, `"kty": "OKP"`) {
		t.Errorf("jwks: %d %s", code, body)
	}
	code, body := get(t, srv.URL+"/.well-known/oauth-authorization-server")
	var meta map[string]any
	if code != 200 || json.Unmarshal([]byte(body), &meta) != nil || meta["token_endpoint"] != "http://gw.test/oauth/token" {
		t.Errorf("metadata: %d %s", code, body)
	}
}

func TestTokenIssuanceIsAuditedAndCounted(t *testing.T) {
	srv, log := newTestServer(t, testConfig())
	form := url.Values{"grant_type": {"client_credentials"}}
	post := func(user, pass string) int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(user, pass)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if post("agent", "s3cret") != 200 || post("agent", "wrong") != 401 {
		t.Fatal("unexpected token endpoint statuses")
	}

	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit lines = %d:\n%s", len(lines), log)
	}
	var granted, denied audit.Entry
	_ = json.Unmarshal([]byte(lines[0]), &granted)
	_ = json.Unmarshal([]byte(lines[1]), &denied)
	if granted.Event != "token" || granted.Decision != "granted" || granted.ClientID != "agent" || len(granted.Scopes) != 1 {
		t.Errorf("granted = %+v", granted)
	}
	if denied.Decision != "denied" || denied.Reason != "invalid_client" {
		t.Errorf("denied = %+v", denied)
	}
	if strings.Contains(log.String(), "s3cret") || strings.Contains(log.String(), "wrong") {
		t.Error("secrets must never reach the audit log")
	}

	_, metricsBody := get(t, srv.URL+"/metrics")
	for _, want := range []string{`mcpguard_token_requests_total{result="granted"} 1`, `mcpguard_token_requests_total{result="invalid_client"} 1`} {
		if !strings.Contains(metricsBody, want) {
			t.Errorf("metrics missing %q:\n%s", want, metricsBody)
		}
	}
}

func TestNewRejectsUnknownDetector(t *testing.T) {
	cfg := testConfig()
	cfg.Detectors.Enable = []string{"nope"}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := New(cfg, key, audit.NewLogger(io.Discard)); err == nil {
		t.Error("expected an error")
	}
}

func TestMCPRouteRequiresAuthentication(t *testing.T) {
	srv, _ := newTestServer(t, testConfig())
	resp, err := http.Post(srv.URL+"/mcp/demo", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestRateLimiterIsBuiltFromConfig(t *testing.T) {
	cfg := testConfig()
	cfg.RateLimit = config.RateLimit{RequestsPerSecond: 1, Burst: 1}
	if _, err := New(cfg, func() ed25519.PrivateKey { _, k, _ := ed25519.GenerateKey(rand.Reader); return k }(), audit.NewLogger(io.Discard)); err != nil {
		t.Fatal(err)
	}
}
