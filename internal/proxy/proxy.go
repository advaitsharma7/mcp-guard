package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/audit"
	"github.com/advaitsharma7/mcp-guard/internal/config"
	"github.com/advaitsharma7/mcp-guard/internal/detect"
	"github.com/advaitsharma7/mcp-guard/internal/inject"
	"github.com/advaitsharma7/mcp-guard/internal/metrics"
	"github.com/advaitsharma7/mcp-guard/internal/ratelimit"
	"github.com/advaitsharma7/mcp-guard/internal/token"
)

// Options are the Proxy's dependencies.
type Options struct {
	Config   *config.Config
	Verifier *token.Verifier
	Redactor *detect.Redactor
	Guard    inject.Guard
	// Audit receives one entry per request. Nil discards entries.
	Audit *audit.Logger
	// Metrics receives counters. Nil uses a private registry.
	Metrics *metrics.Registry
	// Limiter throttles tools/call per client. Nil disables rate limiting.
	Limiter *ratelimit.Limiter
	// Client sends upstream requests. Nil builds one from Config.
	Client *http.Client
}

type upstream struct {
	name   string
	url    string
	bearer string
}

// Proxy is the http.Handler for /mcp/<upstream>.
type Proxy struct {
	Options
	upstreams map[string]upstream
}

// pathPrefix is where the gateway mounts upstreams.
const pathPrefix = "/mcp/"

// New builds a Proxy from opts.
func New(opts Options) (*Proxy, error) {
	if opts.Config == nil || opts.Verifier == nil || opts.Redactor == nil {
		return nil, errors.New("proxy: Config, Verifier and Redactor are required")
	}
	if opts.Audit == nil {
		opts.Audit = audit.NewLogger(io.Discard)
	}
	if opts.Metrics == nil {
		opts.Metrics = metrics.NewRegistry()
	}
	if opts.Client == nil {
		opts.Client = newUpstreamClient(opts.Config.UpstreamTimeout())
	}
	p := &Proxy{Options: opts, upstreams: map[string]upstream{}}
	for name, u := range opts.Config.Upstreams {
		p.upstreams[name] = upstream{name: name, url: u.URL, bearer: u.Bearer()}
	}
	return p, nil
}

// newUpstreamClient returns a client that bounds connection setup and the wait
// for response headers but not the body, which may be a long-lived stream. It
// never follows redirects: the upstream URL is fixed by configuration, and
// following one could send the upstream credential somewhere else.
func newUpstreamClient(headerTimeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	tr.ResponseHeaderTimeout = headerTimeout
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// upstreamFromPath extracts <name> from /mcp/<name>.
func upstreamFromPath(path string) (string, bool) {
	name, ok := strings.CutPrefix(path, pathPrefix)
	if !ok || name == "" || strings.Contains(name, "/") {
		return "", false
	}
	return name, true
}

// ServeHTTP authenticates the caller and dispatches by HTTP method.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	w.Header().Set("X-Request-Id", reqID)

	name, ok := upstreamFromPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	pr, err := authenticate(r, p.Verifier, p.Config)
	if err != nil {
		p.auditDenied(reqID, name, "", authFailureReason(err))
		w.Header().Set("WWW-Authenticate", challenge(err))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// An unknown upstream and one the client has no scope for look the same,
	// so callers cannot enumerate upstream names.
	up, known := p.upstreams[name]
	if !known || !pr.Scopes.CoversUpstream(name) {
		p.auditDenied(reqID, name, pr.ClientID, reasonNoUpstreamAcc)
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	switch r.Method {
	case http.MethodPost:
		p.handlePost(w, r, up, pr, reqID)
	case http.MethodGet, http.MethodDelete:
		p.relayWithoutBody(w, r, up)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// logf reports an operational problem. The gateway has no logger dependency
// of its own; the standard library's default logger is enough for these rare
// events and tests can redirect it.
func (p *Proxy) logf(format string, args ...any) {
	log.Printf("mcp-guard: "+format, args...)
}

// badGateway reports a failed upstream call. The cause is logged but not sent
// to the client, since it can contain internal addresses.
func (p *Proxy) badGateway(w http.ResponseWriter, err error) {
	p.logf("upstream call failed: %v", err)
	http.Error(w, "upstream unavailable", http.StatusBadGateway)
}
