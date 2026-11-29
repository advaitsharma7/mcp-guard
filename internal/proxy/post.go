package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/audit"
	"github.com/advaitsharma7/mcp-guard/internal/detect"
	"github.com/advaitsharma7/mcp-guard/internal/inject"
	"github.com/advaitsharma7/mcp-guard/internal/jsonrpc"
)

// call tracks one in-flight request so its response can be matched to it.
type call struct {
	method  string
	tool    string // set for tools/call
	started time.Time
	logged  bool
	// argsHash identifies the redacted arguments of a tools/call.
	argsHash      string
	reqRedactions detect.Findings

	// Filled in when the response is processed.
	respRedactions detect.Findings
	injection      inject.Outcome
	responded      bool
}

// exchange is the state of one POST: who is calling, what is in flight and
// which responses the gateway produced itself.
type exchange struct {
	p       *Proxy
	pr      *principal
	up      upstream
	reqID   string
	pending map[string]*call
	// calls lists every forwarded message, requests and notifications alike,
	// so each gets exactly one audit record.
	calls []*call
	// status is the upstream's HTTP status once known.
	status int
	// local holds error responses the gateway generated for requests it did
	// not forward. They are merged into whatever the upstream answers.
	local []jsonrpc.Message
}

const (
	msgMethodForbidden = "forbidden: method not permitted for this client"
	msgToolForbidden   = "forbidden: tool not permitted for this client"
	msgRateLimited     = "rate limit exceeded: too many tool calls"
)

// handlePost applies policy to a JSON-RPC POST, forwards what is allowed and
// relays the upstream's answer.
func (p *Proxy) handlePost(w http.ResponseWriter, r *http.Request, up upstream, pr *principal, reqID string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, p.Config.MaxBodyBytes))
	if err != nil {
		p.auditDenied(reqID, up.name, pr.ClientID, reasonInvalidRequest)
		writeRPCError(w, http.StatusRequestEntityTooLarge, nil, jsonrpc.CodeInvalidRequest, "request body too large")
		return
	}
	msgs, batch, perr := jsonrpc.ParseBody(body)
	if perr != nil {
		code := jsonrpc.CodeParseError
		if e, ok := perr.(*jsonrpc.Error); ok {
			code = e.Code
		}
		p.auditDenied(reqID, up.name, pr.ClientID, reasonInvalidRequest)
		writeRPCError(w, http.StatusBadRequest, nil, code, perr.Error())
		return
	}

	ex := &exchange{p: p, pr: pr, up: up, reqID: reqID, pending: map[string]*call{}}
	var forward []jsonrpc.Message
	for i := range msgs {
		if ex.admit(&msgs[i]) {
			forward = append(forward, msgs[i])
		}
	}
	if len(forward) == 0 {
		ex.respondLocally(w, batch)
		return
	}

	var payload any = forward[0]
	if batch {
		payload = forward
	}
	out, err := jsonrpc.Marshal(payload)
	if err != nil {
		p.badGateway(w, err)
		return
	}
	req, err := p.newUpstreamRequest(r.Context(), r, up, bytes.NewReader(out))
	if err != nil {
		ex.finishAll(http.StatusBadGateway, reasonUpstreamError)
		p.badGateway(w, err)
		return
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		ex.finishAll(http.StatusBadGateway, reasonUpstreamError)
		p.badGateway(w, err)
		return
	}
	defer resp.Body.Close()
	ex.status = resp.StatusCode
	defer func() { ex.finishAll(ex.status, "") }()
	ex.relay(w, resp, batch)
}

// admit applies request-side policy to one message and records it as pending.
// It reports whether the message should be forwarded.
func (ex *exchange) admit(m *jsonrpc.Message) bool {
	if m.IsResponse() {
		return true // the client answering a server-initiated request
	}
	c := &call{method: m.Method, started: time.Now()}
	if !ex.pr.Client.AllowsMethod(m.Method) {
		ex.refuse(m, c, jsonrpc.CodeForbidden, msgMethodForbidden, reasonMethodDenied)
		return false
	}
	if m.Method == "tools/call" && !ex.admitToolCall(m, c) {
		return false
	}
	if m.IsRequest() {
		ex.pending[m.IDKey()] = c
	}
	ex.calls = append(ex.calls, c)
	return true
}

// refuse drops a message and records the denial. A request gets an error
// response; a notification has no id to answer, so it just disappears.
func (ex *exchange) refuse(m *jsonrpc.Message, c *call, code int, message, reason string) {
	if m.IsRequest() {
		ex.local = append(ex.local, jsonrpc.NewErrorResponse(m.ID, code, message))
	}
	ex.deny(m, c, reason)
}

// toolCallParams are the parts of tools/call params the gateway reads.
type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// admitToolCall checks that the client's scopes allow the named tool.
func (ex *exchange) admitToolCall(m *jsonrpc.Message, c *call) bool {
	var params toolCallParams
	if err := json.Unmarshal(m.Params, &params); err != nil || params.Name == "" {
		ex.refuse(m, c, jsonrpc.CodeInvalidParams, "tools/call requires params.name", reasonInvalidParams)
		return false
	}
	c.tool = params.Name
	if !ex.pr.Scopes.Allows(ex.up.name, params.Name) {
		ex.refuse(m, c, jsonrpc.CodeForbidden, msgToolForbidden, reasonToolDenied)
		return false
	}
	if ex.p.Limiter != nil && !ex.p.Limiter.Allow(ex.pr.ClientID) {
		ex.refuse(m, c, jsonrpc.CodeRateLimited, msgRateLimited, reasonRateLimited)
		return false
	}
	return ex.redactArguments(m, c)
}

// redactArguments removes secrets and personal data from the tool arguments
// before they leave the gateway, and records what was found. The audit hash is
// taken over the redacted form: a hash of the raw arguments could be used to
// confirm guesses at low-entropy values such as an SSN or a short password.
func (ex *exchange) redactArguments(m *jsonrpc.Message, c *call) bool {
	v, err := jsonrpc.DecodeValue(m.Params)
	params, ok := v.(map[string]any)
	if err != nil || !ok {
		ex.refuse(m, c, jsonrpc.CodeInvalidParams, "tools/call params must be an object", reasonInvalidParams)
		return false
	}
	args, present := params["arguments"]
	if !present {
		return true
	}
	redacted, findings := ex.p.Redactor.Value(args)
	params["arguments"] = redacted
	raw, err := jsonrpc.Marshal(params)
	if err != nil {
		ex.refuse(m, c, jsonrpc.CodeInternalError, "could not encode tool arguments", reasonInvalidParams)
		return false
	}
	m.Params = raw
	c.reqRedactions = findings
	if argsRaw, err := jsonrpc.Marshal(redacted); err == nil {
		c.argsHash = audit.HashBytes(argsRaw)
	}
	return true
}

// respondLocally answers without contacting the upstream: the gateway's own
// error responses, or 202 when nothing needed an answer.
func (ex *exchange) respondLocally(w http.ResponseWriter, batch bool) {
	if len(ex.local) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeMessages(w, http.StatusOK, ex.local, batch)
}

// writeMessages writes responses as one JSON body, as an array for a batch.
func writeMessages(w http.ResponseWriter, status int, msgs []jsonrpc.Message, batch bool) {
	var payload any = msgs
	if !batch && len(msgs) == 1 {
		payload = msgs[0]
	}
	body, _ := jsonrpc.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// writeRPCError writes a single JSON-RPC error response with the HTTP status.
func writeRPCError(w http.ResponseWriter, status int, id []byte, code int, message string) {
	writeMessages(w, status, []jsonrpc.Message{jsonrpc.NewErrorResponse(id, code, message)}, false)
}
