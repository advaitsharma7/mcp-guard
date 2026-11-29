// Command mcp-guard is a security gateway for MCP tool calls. It sits between
// agents and MCP servers, authenticates agents with short-lived OAuth tokens,
// enforces tool-level scopes, redacts secrets and PII, flags prompt injection
// in tool results and writes an audit log.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/audit"
	"github.com/advaitsharma7/mcp-guard/internal/config"
	"github.com/advaitsharma7/mcp-guard/internal/server"
	"github.com/advaitsharma7/mcp-guard/internal/token"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "mcp-guard:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("mcp-guard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the JSON config file (required)")
	addr := fs.String("addr", "", "listen address, overriding the config's \"listen\"")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("-config is required")
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	key, err := token.LoadKeyFile(cfg.SigningKeyPath)
	if err != nil {
		return fmt.Errorf("%w (create one with mcp-guard-keygen)", err)
	}
	auditLog, err := audit.Open(cfg.Audit.Path, cfg.Audit.Fsync)
	if err != nil {
		return err
	}
	defer auditLog.Close()

	handler, err := server.New(cfg, key, auditLog)
	if err != nil {
		return err
	}
	listen := cfg.Listen
	if *addr != "" {
		listen = *addr
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}

	// No WriteTimeout: SSE responses can legitimately stay open for a long time.
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintf(stderr, "mcp-guard listening on http://%s (issuer %s)\n", ln.Addr(), cfg.Issuer)
	return server.Serve(ctx, srv, ln, 10*time.Second)
}
