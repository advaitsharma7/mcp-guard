package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/advaitsharma7/mcp-guard/internal/token"
)

func TestRunWritesKeyAndPrintsMatchingJWK(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.pem")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-out", path}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	priv, err := token.LoadKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var jwk token.JWK
	if err := json.Unmarshal(stdout.Bytes(), &jwk); err != nil {
		t.Fatalf("stdout is not a JWK: %v\n%s", err, stdout.String())
	}
	if want := token.PublicJWK(priv.Public().(ed25519.PublicKey)); jwk != want {
		t.Errorf("printed JWK %+v does not match the written key %+v", jwk, want)
	}
	if !strings.Contains(stderr.String(), path) {
		t.Errorf("stderr should say where the key went: %q", stderr.String())
	}
	if strings.Contains(stdout.String(), "PRIVATE") {
		t.Error("stdout must only carry public material")
	}
}

func TestRunRefusesToOverwriteWithoutForce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.pem")
	var out bytes.Buffer
	if err := run([]string{"-out", path}, &out, &out); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if err := run([]string{"-out", path}, &out, &out); err == nil {
		t.Fatal("second run should fail without -force")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("key file changed despite the refusal")
	}
	if err := run([]string{"-out", path, "-force"}, &out, &out); err != nil {
		t.Fatalf("-force run failed: %v", err)
	}
	if after, _ := os.ReadFile(path); bytes.Equal(before, after) {
		t.Error("-force did not replace the key")
	}
}

func TestRunRejectsUnknownFlags(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-nope"}, &out, &out); err == nil {
		t.Error("expected an error for an unknown flag")
	}
}
