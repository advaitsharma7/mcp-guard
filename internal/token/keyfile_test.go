package token

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestKeyFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(path, priv, false); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	got, err := LoadKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(priv) {
		t.Error("loaded key differs from the written key")
	}
}

func TestWriteKeyFileRefusesToOverwriteUnlessAsked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	first, _ := GenerateKey()
	second, _ := GenerateKey()
	if err := WriteKeyFile(path, first, false); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(path, second, false); err == nil {
		t.Error("overwrite without the flag should fail")
	}
	if got, _ := LoadKeyFile(path); !got.Equal(first) {
		t.Error("existing key was modified by a refused write")
	}
	if err := WriteKeyFile(path, second, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := LoadKeyFile(path); !got.Equal(second) {
		t.Error("overwrite did not replace the key")
	}
}

func TestLoadKeyFileRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(ec)

	cases := map[string]string{
		"missing file": filepath.Join(dir, "nope.pem"),
		"not pem":      write("a.pem", []byte("hello")),
		"wrong block":  write("b.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})),
		"garbage der":  write("c.pem", pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: []byte{1, 2, 3}})),
		"ecdsa key":    write("d.pem", pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der})),
	}
	for name, path := range cases {
		if _, err := LoadKeyFile(path); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
