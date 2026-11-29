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

const upstreamOK = `"upstreams":{"demo":{"url":"http://127.0.0.1:9000/mcp"}}`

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
	const head = `{"issuer":"http://x","signing_key_path":"k.pem","upstreams":`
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
	cfg, err := parseJSON(t, `{"issuer":"http://x","signing_key_path":"k.pem","upstreams":{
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
