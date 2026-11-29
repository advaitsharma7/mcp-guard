package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/token"
)

func writeConfig(t *testing.T, dir string, keyPath string, mutate func(string) string) string {
	t.Helper()
	sum := sha256.Sum256([]byte("secret"))
	cfg := fmt.Sprintf(`{
  "issuer": "http://127.0.0.1:0",
  "signing_key_path": %q,
  "upstreams": {"demo": {"url": "http://127.0.0.1:1/mcp"}},
  "clients": [{"client_id": "a", "client_secret_sha256": %q, "scopes": ["tools:demo/*"]}],
  "audit": {"path": %q}
}`, keyPath, hex.EncodeToString(sum[:]), filepath.Join(dir, "audit.jsonl"))
	if mutate != nil {
		cfg = mutate(cfg)
	}
	// Each call gets its own file so several configs can coexist in one dir.
	f, err := os.CreateTemp(dir, "config-*.json")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	path := f.Name()
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newKeyFile(t *testing.T, dir string) string {
	t.Helper()
	priv, _ := token.GenerateKey()
	p := filepath.Join(dir, "key.pem")
	if err := token.WriteKeyFile(p, priv, false); err != nil {
		t.Fatal(err)
	}
	return p
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	return ln.Addr().String()
}

func TestRunServesHealthzAndStopsOnCancel(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir, newKeyFile(t, dir), nil)
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var stderr bytes.Buffer
	go func() { done <- run(ctx, []string{"-config", cfgPath, "-addr", addr}, &stderr) }()

	var resp *http.Response
	var err error
	for i := 0; i < 50; i++ {
		if resp, err = http.Get("http://" + addr + "/healthz"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("healthz status = %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop")
	}
}

func TestRunErrors(t *testing.T) {
	dir := t.TempDir()
	key := newKeyFile(t, dir)
	good := writeConfig(t, dir, key, nil)

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"no config flag", nil, "-config is required"},
		{"missing config file", []string{"-config", filepath.Join(dir, "nope.json")}, "open config"},
		{"missing key", []string{"-config", writeConfig(t, dir, filepath.Join(dir, "absent.pem"), nil)}, "mcp-guard-keygen"},
		{"bad listen address", []string{"-config", good, "-addr", "not-an-address"}, "address"},
		{"unknown flag", []string{"-bogus"}, "flag provided but not defined"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			err := run(context.Background(), tc.args, &stderr)
			if err == nil || !strings.Contains(err.Error()+stderr.String(), tc.wantErr) {
				t.Errorf("err = %v (stderr %q), want mention of %q", err, stderr.String(), tc.wantErr)
			}
		})
	}
}
