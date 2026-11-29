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

func TestServerValidation(t *testing.T) {
	const ok = `"issuer":"http://127.0.0.1:8080","signing_key_path":"k.pem"`
	tests := []struct {
		name    string
		json    string
		wantErr string // empty means success
	}{
		{"minimal", `{` + ok + `}`, ""},
		{"missing issuer", `{"signing_key_path":"k.pem"}`, "issuer"},
		{"relative issuer", `{"issuer":"gateway","signing_key_path":"k.pem"}`, "issuer"},
		{"ftp issuer", `{"issuer":"ftp://x","signing_key_path":"k.pem"}`, "issuer"},
		{"missing key path", `{"issuer":"http://x"}`, "signing_key_path"},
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
	cfg, err := parseJSON(t, `{"issuer":"https://gw.example.com/","signing_key_path":"k.pem"}`)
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
