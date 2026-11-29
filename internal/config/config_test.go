package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseAppliesDefaults(t *testing.T) {
	cfg, err := decode(strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != DefaultListen || cfg.Audience != DefaultAudience ||
		cfg.TokenTTLSeconds != 300 || cfg.MaxBodyBytes != 4<<20 ||
		cfg.UpstreamTimeoutSeconds != 30 || cfg.Injection.Mode != "flag" || cfg.Injection.Threshold != 5 {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
	if cfg.TokenTTL() != 5*time.Minute || cfg.UpstreamTimeout() != 30*time.Second {
		t.Errorf("durations: %v %v", cfg.TokenTTL(), cfg.UpstreamTimeout())
	}
}

func TestParseKeepsExplicitValues(t *testing.T) {
	cfg, err := decode(strings.NewReader(`{"listen":":9","token_ttl_seconds":60,"injection":{"mode":"block","threshold":8}}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":9" || cfg.TokenTTLSeconds != 60 || cfg.Injection.Mode != "block" || cfg.Injection.Threshold != 8 {
		t.Errorf("explicit values overwritten: %+v", cfg)
	}
}

func TestParseRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	for name, in := range map[string]string{
		"unknown field":   `{"listn":":8080"}`,
		"trailing object": `{} {}`,
		"not json":        `listen: :8080`,
		"wrong type":      `{"token_ttl_seconds":"soon"}`,
	} {
		if _, err := decode(strings.NewReader(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestLoadReportsMissingFileAndNamesPathOnError(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Error("expected an error for a missing file")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"x":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil || !strings.Contains(err.Error(), "bad.json") {
		t.Errorf("error should name the file: %v", err)
	}
}
