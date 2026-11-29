package config

import (
	"strings"
	"testing"
)

// parseJSON runs the full Parse path on a JSON literal.
func parseJSON(t *testing.T, s string) (*Config, error) {
	t.Helper()
	return Parse(strings.NewReader(s))
}

const (
	hash        = `"client_secret_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"`
	clientsOK   = `"clients":[{"client_id":"agent",` + hash + `,"scopes":["tools:demo/*"]}]`
	upstreamOK0 = `"upstreams":{"demo":{"url":"http://127.0.0.1:9000/mcp"}},"audit":{"path":"-"}`
	upstreamOK  = upstreamOK0 + `,` + clientsOK
)

func TestServerValidation(t *testing.T) {
	const ok = `"issuer":"http://127.0.0.1:8080","signing_key_path":"k.pem",` + upstreamOK
	tests := []struct {
		name    string
		json    string
		wantErr string // empty means success
	}{
		{"minimal", `{` + ok + `}`, ""},
		{"missing issuer", `{"signing_key_path":"k.pem",` + upstreamOK + `}`, "issuer"},
		{"relative issuer", `{"issuer":"gateway","signing_key_path":"k.pem",` + upstreamOK + `}`, "issuer"},
		{"ftp issuer", `{"issuer":"ftp://x","signing_key_path":"k.pem",` + upstreamOK + `}`, "issuer"},
		{"missing key path", `{"issuer":"http://x",` + upstreamOK + `}`, "signing_key_path"},
		{"ttl too long", `{` + ok + `,"token_ttl_seconds":7200}`, "token_ttl_seconds"},
		{"negative ttl", `{` + ok + `,"token_ttl_seconds":-5}`, "token_ttl_seconds"},
		{"negative body limit", `{` + ok + `,"max_body_bytes":-1}`, "max_body_bytes"},
		{"negative timeout", `{` + ok + `,"upstream_timeout_seconds":-1}`, "upstream_timeout_seconds"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseJSON(t, tc.json)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error %v does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestIssuerTrailingSlashIsTrimmed(t *testing.T) {
	cfg, err := parseJSON(t, `{"issuer":"https://gw.example.com/","signing_key_path":"k.pem",`+upstreamOK+`}`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Issuer != "https://gw.example.com" {
		t.Errorf("issuer = %q", cfg.Issuer)
	}
}

func TestAllProblemsAreReportedTogether(t *testing.T) {
	_, err := parseJSON(t, `{"token_ttl_seconds":99999}`)
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"issuer", "signing_key_path", "token_ttl_seconds"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
}

func TestUpstreamValidation(t *testing.T) {
	const head = `{"issuer":"http://x","signing_key_path":"k.pem","audit":{"path":"-"},` + clientsOK + `,"upstreams":`
	tests := []struct {
		name, ups, wantErr string
	}{
		{"none", `{}`, "at least one upstream"},
		{"bad name", `{"Git Hub":{"url":"http://h/mcp"}}`, "name must match"},
		{"uppercase name", `{"GitHub":{"url":"http://h/mcp"}}`, "name must match"},
		{"missing url", `{"a":{}}`, "upstreams.a.url"},
		{"relative url", `{"a":{"url":"/mcp"}}`, "upstreams.a.url"},
		{"non-http url", `{"a":{"url":"file:///etc/passwd"}}`, "upstreams.a.url"},
		{"both bearer forms", `{"a":{"url":"http://h/mcp","bearer_token":"x","bearer_token_env":"MCPG_TEST_TOKEN"}}`, "not both"},
		{"env var unset", `{"a":{"url":"http://h/mcp","bearer_token_env":"MCPG_TEST_UNSET"}}`, "MCPG_TEST_UNSET is not set"},
		{"valid", `{"a-1_b":{"url":"https://h.example/mcp","bearer_token":"tok"}}`, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseJSON(t, head+tc.ups+`}`)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error %v does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestUpstreamBearerResolution(t *testing.T) {
	t.Setenv("MCPG_TEST_TOKEN", "from-env")
	cfg, err := parseJSON(t, `{"issuer":"http://x","signing_key_path":"k.pem","audit":{"path":"-"},`+clientsOK+`,"upstreams":{
		"a":{"url":"http://h/mcp","bearer_token_env":"MCPG_TEST_TOKEN"},
		"b":{"url":"http://h/mcp","bearer_token":"static"},
		"c":{"url":"http://h/mcp"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{cfg.Upstreams["a"].Bearer(), cfg.Upstreams["b"].Bearer(), cfg.Upstreams["c"].Bearer()}
	want := []string{"from-env", "static", ""}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("bearer[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestClientValidation(t *testing.T) {
	const head = `{"issuer":"http://x","signing_key_path":"k.pem",` + upstreamOK0 + `,"clients":`
	const good = `{"client_id":"a",` + hash + `,"scopes":["tools:demo/*"]}`
	tests := []struct {
		name, clients, wantErr string
	}{
		{"none", `[]`, "at least one client"},
		{"valid", `[` + good + `]`, ""},
		{"valid with methods", `[{"client_id":"a",` + hash + `,"scopes":["tools:demo/*"],"allowed_methods":["resources/*"]}]`, ""},
		{"missing id", `[{` + hash + `,"scopes":["tools:demo/*"]}]`, "client_id: required"},
		{"duplicate id", `[` + good + `,` + good + `]`, "duplicate client_id"},
		{"missing hash", `[{"client_id":"a","scopes":["tools:demo/*"]}]`, "client_secret_sha256"},
		{"short hash", `[{"client_id":"a","client_secret_sha256":"abcd","scopes":["tools:demo/*"]}]`, "client_secret_sha256"},
		{"non-hex hash", `[{"client_id":"a","client_secret_sha256":"` + strings.Repeat("z", 64) + `","scopes":["tools:demo/*"]}]`, "client_secret_sha256"},
		{"no scopes", `[{"client_id":"a",` + hash + `}]`, "scopes: at least one"},
		{"bad scope", `[{"client_id":"a",` + hash + `,"scopes":["demo/*"]}]`, "scopes:"},
		{"match-all method", `[{"client_id":"a",` + hash + `,"scopes":["tools:demo/*"],"allowed_methods":["*"]}]`, "allowed_methods"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseJSON(t, head+tc.clients+`}`)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error %v does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestPolicyValidation(t *testing.T) {
	const head = `{"issuer":"http://x","signing_key_path":"k.pem",` + upstreamOK + `,`
	tests := []struct {
		name, extra, wantErr string
	}{
		{"unknown detector", `"detectors":{"enable":["nope"]}`, "unknown detector"},
		{"known detectors", `"detectors":{"enable":["ipv4"],"disable":["email"]}`, ""},
		{"bad injection mode", `"injection":{"mode":"panic"}`, "injection.mode"},
		{"block mode", `"injection":{"mode":"block","threshold":3}`, ""},
		{"negative threshold", `"injection":{"threshold":-1}`, "injection.threshold"},
		{"negative rate", `"rate_limit":{"requests_per_second":-1,"burst":1}`, "must not be negative"},
		{"rate without burst", `"rate_limit":{"requests_per_second":5}`, "set together"},
		{"burst without rate", `"rate_limit":{"burst":5}`, "set together"},
		{"rate ok", `"rate_limit":{"requests_per_second":5,"burst":10}`, ""},
		{"audit file", `"audit":{"path":"audit.jsonl","fsync":true}`, ""},
		{"empty audit path", `"audit":{"path":""}`, "audit.path"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseJSON(t, head+tc.extra+`}`)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error %v does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestBearerFallsBackToStaticTokenWithoutValidation(t *testing.T) {
	if got := (Upstream{BearerToken: "tok"}).Bearer(); got != "tok" {
		t.Errorf("Bearer() = %q", got)
	}
	if got := (Upstream{}).Bearer(); got != "" {
		t.Errorf("Bearer() = %q", got)
	}
}
