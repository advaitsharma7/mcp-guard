package metrics

import (
	"net/http"
	"time"
)

var latencyBounds = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// Registry holds every metric the gateway exports.
type Registry struct {
	requests       *counterVec
	redactions     *counterVec
	injectionFlags *counterVec
	tokens         *counterVec
	upstream       *histogram
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{
		requests:       newCounterVec("mcpguard_requests_total", "JSON-RPC requests by gateway decision.", "decision"),
		redactions:     newCounterVec("mcpguard_redactions_total", "Redactions by detector and direction.", "detector", "direction"),
		injectionFlags: newCounterVec("mcpguard_injection_flags_total", "Tool results over the injection threshold, by mode.", "action"),
		tokens:         newCounterVec("mcpguard_token_requests_total", "Token endpoint requests by result.", "result"),
		upstream:       newHistogram("mcpguard_upstream_duration_seconds", "Time from forwarding a request to the upstream's response.", latencyBounds),
	}
}

// Request counts one request with the given decision (allowed, denied, ...).
func (r *Registry) Request(decision string) { r.requests.add(1, decision) }

// Redactions counts findings; direction is "request" or "response".
func (r *Registry) Redactions(direction string, findings map[string]int) {
	for detector, n := range findings {
		r.redactions.add(uint64(n), detector, direction)
	}
}

// InjectionFlag counts a tool result that crossed the threshold; action is
// "flagged" or "blocked".
func (r *Registry) InjectionFlag(action string) { r.injectionFlags.add(1, action) }

// Token counts a token request; result is "granted" or an OAuth error code.
func (r *Registry) Token(result string) { r.tokens.add(1, result) }

// Upstream records how long an upstream call took.
func (r *Registry) Upstream(d time.Duration) { r.upstream.observe(d) }

// Handler serves the metrics in Prometheus text format.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		r.requests.writeTo(w)
		r.redactions.writeTo(w)
		r.injectionFlags.writeTo(w)
		r.tokens.writeTo(w)
		r.upstream.writeTo(w)
	})
}
