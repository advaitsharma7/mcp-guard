package proxy

import (
	"net/http"
	"strings"
	"testing"
)

const pingBody = `{"jsonrpc":"2.0","id":1,"method":"ping"}`

func TestUnauthenticatedRequestsGet401(t *testing.T) {
	e := newEnv(t, envOptions{})
	for name, tok := range map[string]string{"missing": "", "garbage": "abc.def.ghi"} {
		resp := e.do(tok, pingBody)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
		want := `Bearer error="invalid_token"`
		if name == "missing" {
			want = "Bearer"
		}
		if got := resp.Header.Get("WWW-Authenticate"); got != want {
			t.Errorf("%s: WWW-Authenticate = %q, want %q", name, got, want)
		}
	}
	if len(e.upstreamSaw()) != 0 {
		t.Error("an unauthenticated request reached the upstream")
	}
}

func TestUnknownPathsAndUpstreams(t *testing.T) {
	e := newEnv(t, envOptions{})
	tok := e.admin()
	if resp := e.doTo("/other", http.MethodPost, tok, pingBody); resp.StatusCode != 404 {
		t.Errorf("/other: %d", resp.StatusCode)
	}
	if resp := e.doTo("/mcp/demo/extra", http.MethodPost, tok, pingBody); resp.StatusCode != 404 {
		t.Errorf("/mcp/demo/extra: %d", resp.StatusCode)
	}
	// Unknown upstream is indistinguishable from one the client cannot use.
	unknown := e.doTo("/mcp/nope", http.MethodPost, tok, pingBody)
	noScope := e.doTo("/mcp/demo", http.MethodPost, e.bearer("nobody", "n"), pingBody)
	if unknown.StatusCode != 403 || noScope.StatusCode != 403 {
		t.Errorf("statuses %d and %d, want 403 for both", unknown.StatusCode, noScope.StatusCode)
	}
	if unknown.Header.Get("WWW-Authenticate") != noScope.Header.Get("WWW-Authenticate") {
		t.Error("responses differ, which would reveal which upstreams exist")
	}
}

func TestPostIsForwardedAndHeadersAreHandled(t *testing.T) {
	e := newEnv(t, envOptions{mutate: func(c *configT) { c.Upstreams["demo"] = withBearer(c.Upstreams["demo"], "upstream-secret") }})
	resp := e.do(e.admin(), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if resp.StatusCode != 200 || !strings.Contains(readBody(t, resp), "demo-mcp-server") {
		t.Fatalf("initialize failed: %d", resp.StatusCode)
	}
	session := resp.Header.Get("Mcp-Session-Id")
	if session == "" {
		t.Fatal("Mcp-Session-Id from the upstream was not passed back")
	}
	if resp.Header.Get("X-Request-Id") == "" {
		t.Error("gateway should tag responses with X-Request-Id")
	}
	// A follow-up request carrying the session id must reach the upstream with it.
	resp = e.do(e.admin(), pingBody, "Mcp-Session-Id", session)
	if resp.StatusCode != 200 {
		t.Errorf("session header not forwarded: %d", resp.StatusCode)
	}
	resp = e.do(e.admin(), pingBody, "Mcp-Session-Id", "bogus")
	if resp.StatusCode != 404 {
		t.Errorf("upstream's 404 for an unknown session should pass through, got %d", resp.StatusCode)
	}
}

func TestClientTokenIsNeverForwardedUpstream(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.do(e.admin(), pingBody)
	for _, a := range e.upstreamSaw() {
		if a != "" {
			t.Errorf("upstream saw Authorization %q although none is configured", a)
		}
	}
}

func TestConfiguredUpstreamBearerIsSent(t *testing.T) {
	e := newEnv(t, envOptions{mutate: func(c *configT) { c.Upstreams["demo"] = withBearer(c.Upstreams["demo"], "upstream-secret") }})
	_ = readBody(t, e.do(e.admin(), pingBody))
	saw := e.upstreamSaw()
	if len(saw) != 1 || saw[0] != "Bearer upstream-secret" {
		t.Errorf("upstream saw %v", saw)
	}
}

func TestUnsupportedHTTPMethod(t *testing.T) {
	e := newEnv(t, envOptions{})
	resp := e.doTo("/mcp/demo", http.MethodPut, e.admin(), "")
	if resp.StatusCode != 405 || resp.Header.Get("Allow") == "" {
		t.Errorf("status %d allow %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
}

func TestDeleteAndGetAreRelayed(t *testing.T) {
	e := newEnv(t, envOptions{})
	if resp := e.doTo("/mcp/demo", http.MethodDelete, e.admin(), ""); resp.StatusCode != 200 {
		t.Errorf("DELETE: %d", resp.StatusCode)
	}
	// The demo upstream has no GET stream, so its 405 must come back as is.
	if resp := e.doTo("/mcp/demo", http.MethodGet, e.admin(), ""); resp.StatusCode != 405 {
		t.Errorf("GET: %d", resp.StatusCode)
	}
}

func TestUnreachableUpstreamGives502(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.upstream.Close()
	if resp := e.do(e.admin(), pingBody); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestBadGatewayDoesNotLeakUpstreamAddress(t *testing.T) {
	e := newEnv(t, envOptions{})
	tok := e.admin()
	addr := strings.TrimPrefix(e.upstream.URL, "http://")
	e.upstream.Close()
	body := readBody(t, e.do(tok, pingBody))
	if strings.Contains(body, addr) || !strings.Contains(body, "upstream unavailable") {
		t.Errorf("body = %q", body)
	}
}
