package server

import (
	"crypto/ed25519"
	"fmt"
	"net/http"

	"github.com/advaitsharma7/mcp-guard/internal/audit"
	"github.com/advaitsharma7/mcp-guard/internal/config"
	"github.com/advaitsharma7/mcp-guard/internal/detect"
	"github.com/advaitsharma7/mcp-guard/internal/inject"
	"github.com/advaitsharma7/mcp-guard/internal/metrics"
	"github.com/advaitsharma7/mcp-guard/internal/proxy"
	"github.com/advaitsharma7/mcp-guard/internal/ratelimit"
	"github.com/advaitsharma7/mcp-guard/internal/token"
)

// New builds the gateway handler for cfg, signing tokens with key and
// recording to auditLog.
func New(cfg *config.Config, key ed25519.PrivateKey, auditLog *audit.Logger) (http.Handler, error) {
	reg := metrics.NewRegistry()

	redactor, err := detect.New(detect.Options{Enable: cfg.Detectors.Enable, Disable: cfg.Detectors.Disable})
	if err != nil {
		return nil, fmt.Errorf("detectors: %w", err)
	}

	tokens := token.NewServer(cfg, key)
	tokens.OnEvent = func(e token.Event) { recordTokenEvent(auditLog, reg, e) }

	var limiter *ratelimit.Limiter
	if cfg.RateLimit.RequestsPerSecond > 0 {
		limiter = ratelimit.New(cfg.RateLimit.RequestsPerSecond, cfg.RateLimit.Burst)
	}
	gateway, err := proxy.New(proxy.Options{
		Config:   cfg,
		Verifier: tokens.Verifier(),
		Redactor: redactor,
		Guard:    inject.Guard{Mode: inject.Mode(cfg.Injection.Mode), Threshold: cfg.Injection.Threshold},
		Audit:    auditLog,
		Metrics:  reg,
		Limiter:  limiter,
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("/metrics", reg.Handler())
	mux.HandleFunc(token.TokenPath, tokens.ServeToken)
	mux.HandleFunc(token.JWKSPath, tokens.ServeJWKS)
	mux.HandleFunc(token.MetadataPath, tokens.ServeMetadata)
	mux.Handle("/mcp/", gateway)
	return mux, nil
}

// recordTokenEvent writes the audit entry and metric for one token request.
func recordTokenEvent(log *audit.Logger, reg *metrics.Registry, e token.Event) {
	entry := audit.Entry{Event: audit.EventToken, ClientID: e.ClientID}
	if e.Granted {
		entry.Decision = audit.DecisionGranted
		entry.Scopes = e.Scopes
		reg.Token("granted")
	} else {
		entry.Decision = audit.DecisionDenied
		entry.Reason = e.Reason
		reg.Token(e.Reason)
	}
	// A failing audit sink must not stop token issuance; the proxy reports
	// the same failure on its own writes.
	_ = log.Write(entry)
}
