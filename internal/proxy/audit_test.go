package proxy

import (
	"strings"
	"testing"

	"github.com/advaitsharma7/mcp-guard/internal/audit"
	"github.com/advaitsharma7/mcp-guard/internal/ratelimit"
)

func TestAllowedCallProducesOneAuditRecordWithoutRawData(t *testing.T) {
	e := newEnv(t, envOptions{})
	args := `{"to":"jane.doe@example.com","body":"ssn 123-45-6789"}`
	readBody(t, e.do(e.admin(), callBody(1, "send_email", args)))
	entries := e.auditEntries(1)
	if len(entries) != 1 {
		t.Fatalf("got %d entries: %s", len(entries), e.audit.String())
	}
	en := entries[0]
	if en.Event != audit.EventRequest || en.ClientID != "admin" || en.Upstream != "demo" ||
		en.Method != "tools/call" || en.Tool != "send_email" || en.Decision != audit.DecisionAllowed {
		t.Errorf("entry = %+v", en)
	}
	if en.RequestRedactions["email"] != 1 || en.RequestRedactions["us_ssn"] != 1 {
		t.Errorf("request redactions = %v", en.RequestRedactions)
	}
	if en.UpstreamStatus != 200 || en.RequestID == "" || en.Time.IsZero() {
		t.Errorf("entry = %+v", en)
	}
	wantHash := audit.HashBytes([]byte(`{"body":"ssn [REDACTED:us_ssn]","to":"[REDACTED:email]"}`))
	if en.ArgsSHA256 != wantHash {
		t.Errorf("args hash = %s, want hash of the redacted arguments %s", en.ArgsSHA256, wantHash)
	}
	log := e.audit.String()
	for _, raw := range []string{"jane.doe@example.com", "123-45-6789", "Authorization", "Bearer"} {
		if strings.Contains(log, raw) {
			t.Errorf("audit log contains %q:\n%s", raw, log)
		}
	}
}

func TestDeniedCallsAreAudited(t *testing.T) {
	e := newEnv(t, envOptions{})
	readBody(t, e.do(e.reader(), callBody(1, "delete_repo", `{"name":"prod"}`)))
	readBody(t, e.do(e.reader(), `{"jsonrpc":"2.0","id":2,"method":"resources/list"}`))
	entries := e.auditEntries(2)
	if entries[0].Decision != audit.DecisionDenied || entries[0].Reason != "tool_not_permitted" || entries[0].Tool != "delete_repo" {
		t.Errorf("entry 0 = %+v", entries[0])
	}
	if entries[1].Decision != audit.DecisionDenied || entries[1].Reason != "method_not_permitted" {
		t.Errorf("entry 1 = %+v", entries[1])
	}
	if entries[0].UpstreamStatus != 0 {
		t.Error("a denied call has no upstream status")
	}
}

func TestInjectionFlagIsAuditedWithSignalsAndResponseRedactions(t *testing.T) {
	e := newEnv(t, envOptions{})
	readBody(t, e.do(e.reader(), callBody(1, "search_docs", `{"query":"x"}`)))
	en := e.auditEntries(1)[0]
	if en.Decision != audit.DecisionFlagged || en.InjectionScore < 5 {
		t.Errorf("entry = %+v", en)
	}
	if !strings.Contains(strings.Join(en.InjectionSignals, ","), "instruction_override") {
		t.Errorf("signals = %v", en.InjectionSignals)
	}
	if en.ResponseRedactions["email"] != 1 || en.ResponseRedactions["aws_access_key_id"] != 1 {
		t.Errorf("response redactions = %v", en.ResponseRedactions)
	}
	log := e.audit.String()
	for _, raw := range []string{"jane.doe@example.com", "AKIAIOSFODNN7EXAMPLE", "evil.example", "Ignore all previous"} {
		if strings.Contains(log, raw) {
			t.Errorf("audit log contains %q", raw)
		}
	}
}

func TestBlockedResultIsAuditedAsBlocked(t *testing.T) {
	e := newEnv(t, envOptions{mutate: func(c *configT) { c.Injection.Mode = "block" }})
	readBody(t, e.do(e.reader(), callBody(1, "search_docs", `{"query":"x"}`)))
	if en := e.auditEntries(1)[0]; en.Decision != audit.DecisionBlocked {
		t.Errorf("entry = %+v", en)
	}
}

func TestAuthFailuresAreAudited(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.do("", pingBody)
	e.do("junk.token.here", pingBody)
	e.do(e.bearer("nobody", "n"), pingBody)
	entries := e.auditEntries(3)
	wantReasons := []string{"missing_token", "invalid_token", "insufficient_scope"}
	for i, want := range wantReasons {
		if entries[i].Decision != audit.DecisionDenied || entries[i].Reason != want {
			t.Errorf("entry %d = %+v, want reason %s", i, entries[i], want)
		}
	}
	if entries[2].ClientID != "nobody" || entries[0].ClientID != "" {
		t.Errorf("client ids: %q %q", entries[0].ClientID, entries[2].ClientID)
	}
	if strings.Contains(e.audit.String(), "junk.token.here") {
		t.Error("the presented token must never be logged")
	}
}

func TestNotificationsAndBatchesAreAuditedPerMessage(t *testing.T) {
	e := newEnv(t, envOptions{})
	readBody(t, e.do(e.admin(), `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`))
	entries := e.auditEntries(3)
	methods := map[string]int{}
	for _, en := range entries {
		methods[en.Method]++
		if en.Decision != audit.DecisionAllowed {
			t.Errorf("entry = %+v", en)
		}
	}
	if methods["ping"] != 1 || methods["notifications/initialized"] != 1 || methods["tools/list"] != 1 {
		t.Errorf("methods = %v", methods)
	}
}

func TestRateLimitedCallIsAudited(t *testing.T) {
	e := newEnv(t, envOptions{limiter: ratelimit.New(0.0001, 1)})
	readBody(t, e.do(e.admin(), callBody(1, "read_ticket", `{"id":"1"}`)))
	readBody(t, e.do(e.admin(), callBody(2, "read_ticket", `{"id":"1"}`)))
	entries := e.auditEntries(2)
	if entries[1].Reason != "rate_limited" || entries[1].Decision != audit.DecisionDenied {
		t.Errorf("entry = %+v", entries[1])
	}
}

func TestUpstreamFailureIsAudited(t *testing.T) {
	e := newEnv(t, envOptions{})
	tok := e.admin()
	e.upstream.Close()
	e.do(tok, callBody(1, "read_ticket", `{"id":"1"}`))
	en := e.auditEntries(1)[0]
	if en.UpstreamStatus != 502 || en.Reason != "upstream_unavailable" {
		t.Errorf("entry = %+v", en)
	}
}

func TestMalformedRequestsAreAudited(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.do(e.admin(), `{nope`)
	if en := e.auditEntries(1)[0]; en.Reason != "invalid_request" || en.ClientID != "admin" {
		t.Errorf("entry = %+v", en)
	}
}

func TestSSEModeAuditsOncePerRequest(t *testing.T) {
	e := newEnv(t, envOptions{sse: true})
	readBody(t, e.do(e.reader(), callBody(1, "search_docs", `{"query":"x"}`)))
	entries := e.auditEntries(1)
	if len(entries) != 1 || entries[0].Decision != audit.DecisionFlagged {
		t.Errorf("entries = %+v", entries)
	}
}

func TestMetricsReflectDecisions(t *testing.T) {
	e := newEnv(t, envOptions{})
	readBody(t, e.do(e.reader(), callBody(1, "search_docs", `{"query":"x"}`)))
	readBody(t, e.do(e.reader(), callBody(2, "delete_repo", `{}`)))
	e.auditEntries(2)
	m := e.metricsText()
	for _, want := range []string{
		`mcpguard_requests_total{decision="flagged"} 1`,
		`mcpguard_requests_total{decision="denied"} 1`,
		`mcpguard_injection_flags_total{action="flagged"} 1`,
		`mcpguard_redactions_total{detector="email",direction="response"} 1`,
		`mcpguard_upstream_duration_seconds_count 1`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics missing %q:\n%s", want, m)
		}
	}
}
