package config

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"
)

// TestExampleConfigsAreValid keeps every file in examples/ loadable, so the
// documented configurations cannot rot as the schema changes.
func TestExampleConfigsAreValid(t *testing.T) {
	// Environment variables the examples reference for upstream credentials.
	for _, name := range []string{"GITHUB_MCP_TOKEN", "JIRA_MCP_TOKEN"} {
		t.Setenv(name, "test-value")
	}
	paths, err := filepath.Glob(filepath.Join("..", "..", "examples", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no example configs found")
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			if _, err := Load(path); err != nil {
				t.Errorf("%v", err)
			}
		})
	}
}

func TestQuickstartConfigMatchesDocumentedSecrets(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "examples", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"reader-agent": hashSecret("demo-reader-secret"),
		"admin-agent":  hashSecret("demo-admin-secret"),
	}
	for id, hash := range want {
		c, ok := cfg.Client(id)
		if !ok || c.SecretSHA256 != hash {
			t.Errorf("client %s: hash %q does not match the secret the README uses", id, c.SecretSHA256)
		}
	}
}

func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
