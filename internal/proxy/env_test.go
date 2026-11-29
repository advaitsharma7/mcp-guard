package proxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/audit"
	"github.com/advaitsharma7/mcp-guard/internal/config"
	"github.com/advaitsharma7/mcp-guard/internal/demo"
	"github.com/advaitsharma7/mcp-guard/internal/detect"
	"github.com/advaitsharma7/mcp-guard/internal/inject"
	"github.com/advaitsharma7/mcp-guard/internal/metrics"
	"github.com/advaitsharma7/mcp-guard/internal/ratelimit"
	"github.com/advaitsharma7/mcp-guard/internal/token"
)

// env is a running demo upstream behind a Proxy, with helpers to make calls.
type env struct {
	t        *testing.T
	proxy    *Proxy
	server   *httptest.Server // the proxy
	upstream *httptest.Server
	demo     *demo.Server
	tokens   *token.Server

	mu      sync.Mutex
	calls   []string // tool names that reached the upstream
	args    []json.RawMessage
	audit   *syncBuffer
	metrics *metrics.Registry

	// upstreamAuth records the Authorization header the upstream saw.
	upstreamAuth []string
}

type envOptions struct {
	sse    bool
	mutate func(*config.Config)
	// handler replaces the demo server as the upstream, to test how the
	// gateway treats misbehaving upstreams.
	handler http.Handler
	limiter *ratelimit.Limiter
}

func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func newEnv(t *testing.T, o envOptions) *env {
	t.Helper()
	e := &env{t: t, demo: demo.New(o.sse)}
	e.demo.OnCall = func(tool string, args json.RawMessage) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.calls = append(e.calls, tool)
		e.args = append(e.args, args)
	}
	e.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.upstreamAuth = append(e.upstreamAuth, r.Header.Get("Authorization"))
		e.mu.Unlock()
		if o.handler != nil {
			o.handler.ServeHTTP(w, r)
			return
		}
		e.demo.ServeHTTP(w, r)
	}))
	t.Cleanup(e.upstream.Close)

	cfg := &config.Config{
		Issuer: "http://gw", Audience: "mcp-guard", TokenTTLSeconds: 300, MaxBodyBytes: 1 << 20,
		UpstreamTimeoutSeconds: 5,
		Upstreams:              map[string]config.Upstream{"demo": {URL: e.upstream.URL}},
		Clients: []config.Client{
			{ID: "reader", SecretSHA256: hashSecret("r"), Scopes: []string{"tools:demo/search_docs", "tools:demo/read_ticket"}},
			{ID: "admin", SecretSHA256: hashSecret("a"), Scopes: []string{"tools:demo/*", "deny:demo/delete_repo"}},
			{ID: "nobody", SecretSHA256: hashSecret("n"), Scopes: []string{"tools:other/*"}},
		},
		Injection: config.Injection{Mode: "flag", Threshold: 5},
	}
	if o.mutate != nil {
		o.mutate(cfg)
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	e.tokens = token.NewServer(cfg, priv)

	e.audit = &syncBuffer{}
	e.metrics = metrics.NewRegistry()
	red, err := detect.New(detect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Options{
		Config: cfg, Verifier: e.tokens.Verifier(), Redactor: red,
		Guard:   inject.Guard{Mode: inject.Mode(cfg.Injection.Mode), Threshold: cfg.Injection.Threshold},
		Limiter: o.limiter,
		Audit:   audit.NewLogger(e.audit),
		Metrics: e.metrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.proxy = p
	e.server = httptest.NewServer(p)
	t.Cleanup(e.server.Close)
	return e
}

// bearer issues a token for the client by calling the real token endpoint
// handler, so tests exercise the same tokens production would.
func (e *env) bearer(client, secret string) string {
	e.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=client_credentials"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(client, secret)
	w := httptest.NewRecorder()
	e.tokens.ServeToken(w, r)
	if w.Code != 200 {
		e.t.Fatalf("token request for %s failed: %d %s", client, w.Code, w.Body)
	}
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		e.t.Fatal(err)
	}
	return resp.AccessToken
}

func (e *env) reader() string { return e.bearer("reader", "r") }
func (e *env) admin() string  { return e.bearer("admin", "a") }

// do sends a POST to /mcp/demo and returns the response.
func (e *env) do(tok, body string, headers ...string) *http.Response {
	e.t.Helper()
	return e.doTo("/mcp/demo", http.MethodPost, tok, body, headers...)
}

func (e *env) doTo(path, method, tok, body string, headers ...string) *http.Response {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.server.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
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
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (e *env) calledTools() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.calls...)
}

func (e *env) upstreamSaw() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.upstreamAuth...)
}

// Short aliases used by tests that tweak the config.
type configT = config.Config

func withBearer(u config.Upstream, bearerValue string) config.Upstream {
	u.BearerToken = bearerValue
	return u
}

// upstreamArgs returns the raw arguments of every tool call the upstream ran.
func (e *env) upstreamArgs() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, len(e.args))
	for i, a := range e.args {
		out[i] = string(a)
	}
	return out
}

// syncBuffer is a concurrency-safe buffer for the audit log.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// auditEntries waits until at least n records exist and returns them all.
// Records for notifications are written just after the response, so a short
// poll is needed.
func (e *env) auditEntries(n int) []audit.Entry {
	e.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var entries []audit.Entry
		for _, line := range strings.Split(strings.TrimSpace(e.audit.String()), "\n") {
			if line == "" {
				continue
			}
			var en audit.Entry
			if err := json.Unmarshal([]byte(line), &en); err != nil {
				e.t.Fatalf("bad audit line %q: %v", line, err)
			}
			entries = append(entries, en)
		}
		if len(entries) >= n || time.Now().After(deadline) {
			if len(entries) < n {
				e.t.Fatalf("got %d audit entries, want %d:\n%s", len(entries), n, e.audit.String())
			}
			return entries
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// metricsText renders the current metrics.
func (e *env) metricsText() string {
	w := httptest.NewRecorder()
	e.metrics.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	return w.Body.String()
}
