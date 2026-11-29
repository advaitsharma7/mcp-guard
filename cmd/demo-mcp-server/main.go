// Command demo-mcp-server runs a tiny MCP server for trying out mcp-guard. Its
// tools return fake secrets and a prompt-injection attempt on purpose.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/demo"
	"github.com/advaitsharma7/mcp-guard/internal/server"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "demo-mcp-server:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("demo-mcp-server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:9000", "address to listen on")
	sse := fs.Bool("sse", false, "answer POSTs with text/event-stream instead of a JSON body")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", demo.New(*sse))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintf(stderr, "demo MCP server listening on http://%s/mcp (sse=%v)\n", ln.Addr(), *sse)
	return server.Serve(ctx, srv, ln, 5*time.Second)
}
