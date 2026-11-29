package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRegistryHandlerOutput(t *testing.T) {
	r := NewRegistry()
	r.Request("allowed")
	r.Request("allowed")
	r.Request("denied")
	r.Redactions("response", map[string]int{"email": 2, "us_phone": 1})
	r.Redactions("request", map[string]int{"email": 1})
	r.InjectionFlag("flagged")
	r.Token("granted")
	r.Token("invalid_client")
	r.Upstream(20 * time.Millisecond)

	w := httptest.NewRecorder()
	r.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Errorf("content type = %q", ct)
	}
	body := w.Body.String()
	for _, want := range []string{
		`mcpguard_requests_total{decision="allowed"} 2`,
		`mcpguard_requests_total{decision="denied"} 1`,
		`mcpguard_redactions_total{detector="email",direction="response"} 2`,
		`mcpguard_redactions_total{detector="email",direction="request"} 1`,
		`mcpguard_redactions_total{detector="us_phone",direction="response"} 1`,
		`mcpguard_injection_flags_total{action="flagged"} 1`,
		`mcpguard_token_requests_total{result="granted"} 1`,
		`mcpguard_token_requests_total{result="invalid_client"} 1`,
		`mcpguard_upstream_duration_seconds_bucket{le="0.025"} 1`,
		`mcpguard_upstream_duration_seconds_count 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
}

func TestRegistryStartsEmptyButWellFormed(t *testing.T) {
	w := httptest.NewRecorder()
	NewRegistry().Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(w.Body.String(), "# TYPE mcpguard_requests_total counter") {
		t.Errorf("headers missing: %s", w.Body)
	}
}
