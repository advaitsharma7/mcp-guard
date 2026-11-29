// Command mcp-guard-keygen creates the Ed25519 key mcp-guard signs access
// tokens with and prints its public JWK.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/advaitsharma7/mcp-guard/internal/token"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "mcp-guard-keygen:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mcp-guard-keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "signing-key.pem", "path to write the private key (PKCS#8 PEM, mode 0600)")
	force := fs.Bool("force", false, "replace an existing key file (invalidates all issued tokens)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	priv, err := token.GenerateKey()
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	if err := token.WriteKeyFile(*out, priv, *force); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "wrote private key to %s\n", *out)

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(token.PublicJWK(priv.Public().(ed25519.PublicKey)))
}
