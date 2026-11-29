package proxy

import (
	"errors"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/audit"
	"github.com/advaitsharma7/mcp-guard/internal/jsonrpc"
	"github.com/advaitsharma7/mcp-guard/internal/token"
)

// Fixed reasons recorded for denials. They are phrases, never request data.
const (
	reasonMissingToken   = "missing_token"
	reasonInvalidToken   = "invalid_token"
	reasonTokenExpired   = "token_expired"
	reasonNoUpstreamAcc  = "insufficient_scope"
	reasonMethodDenied   = "method_not_permitted"
	reasonToolDenied     = "tool_not_permitted"
	reasonRateLimited    = "rate_limited"
	reasonInvalidParams  = "invalid_params"
	reasonInvalidRequest = "invalid_request"
	reasonUpstreamError  = "upstream_unavailable"
)

// authFailureReason maps an authentication error to an audit reason without
// echoing anything the caller controlled.
func authFailureReason(err error) string {
	switch {
	case errors.Is(err, errNoCredentials):
		return reasonMissingToken
	case errors.Is(err, token.ErrExpired):
		return reasonTokenExpired
	default:
		return reasonInvalidToken
	}
}

// writeAudit records an entry and reports a failure to write it; a broken
// audit sink must be visible to operators but must not break the request.
func (p *Proxy) writeAudit(e audit.Entry) {
	if err := p.Audit.Write(e); err != nil {
		p.logf("%v", err)
	}
}

// auditDenied records a request refused before any message was examined.
func (p *Proxy) auditDenied(reqID, upstreamName, clientID, reason string) {
	p.Metrics.Request(audit.DecisionDenied)
	p.writeAudit(audit.Entry{
		Event: audit.EventRequest, RequestID: reqID, ClientID: clientID, Upstream: upstreamName,
		Decision: audit.DecisionDenied, Reason: reason,
	})
}

// decisionFor derives the audit decision for a call that was forwarded.
func decisionFor(c *call) string {
	switch {
	case c.injection.Blocked:
		return audit.DecisionBlocked
	case c.injection.Flagged:
		return audit.DecisionFlagged
	default:
		return audit.DecisionAllowed
	}
}

// deny records a message the gateway refused.
func (ex *exchange) deny(m *jsonrpc.Message, c *call, reason string) {
	c.logged = true
	ex.p.Metrics.Request(audit.DecisionDenied)
	ex.p.writeAudit(audit.Entry{
		Event: audit.EventRequest, RequestID: ex.reqID, ClientID: ex.pr.ClientID, Upstream: ex.up.name,
		Method: m.Method, Tool: c.tool, Decision: audit.DecisionDenied, Reason: reason,
		ArgsSHA256: c.argsHash,
	})
}

// finish records a forwarded message once its outcome is known. It is safe to
// call more than once; only the first call writes.
func (ex *exchange) finish(c *call, status int, reason string) {
	if c.logged {
		return
	}
	c.logged = true
	latency := time.Since(c.started)
	decision := decisionFor(c)

	ex.p.Metrics.Request(decision)
	ex.p.Metrics.Redactions("request", c.reqRedactions)
	ex.p.Metrics.Redactions("response", c.respRedactions)
	if c.responded {
		ex.p.Metrics.Upstream(latency)
	}
	switch decision {
	case audit.DecisionBlocked:
		ex.p.Metrics.InjectionFlag("blocked")
	case audit.DecisionFlagged:
		ex.p.Metrics.InjectionFlag("flagged")
	}

	ex.p.writeAudit(audit.Entry{
		Event: audit.EventRequest, RequestID: ex.reqID, ClientID: ex.pr.ClientID, Upstream: ex.up.name,
		Method: c.method, Tool: c.tool, Decision: decision, Reason: reason,
		RequestRedactions:  nonEmpty(c.reqRedactions),
		ResponseRedactions: nonEmpty(c.respRedactions),
		InjectionScore:     c.injection.Score, InjectionSignals: c.injection.Signals,
		StrippedChars:  c.injection.Stripped,
		UpstreamStatus: status, LatencyMS: float64(latency.Microseconds()) / 1000,
		ArgsSHA256: c.argsHash,
	})
}

// finishAll records every forwarded message that has no record yet: those
// with no response (notifications, or a stream that ended early) and those
// whose upstream call failed.
func (ex *exchange) finishAll(status int, reason string) {
	for _, c := range ex.calls {
		ex.finish(c, status, reason)
	}
}

// nonEmpty returns nil for an empty map so it is omitted from the audit entry.
func nonEmpty(m map[string]int) map[string]int {
	if len(m) == 0 {
		return nil
	}
	return m
}
