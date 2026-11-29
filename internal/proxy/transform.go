package proxy

import (
	"github.com/advaitsharma7/mcp-guard/internal/detect"
	"github.com/advaitsharma7/mcp-guard/internal/jsonrpc"
)

// transform rewrites one upstream message on its way to the client. It
// reports false when the message must be dropped.
//
// Requests and notifications from the upstream pass through. A response is
// matched to the request it answers by id, which is how the gateway knows
// whether it is looking at a tools/list or a tools/call result.
func (ex *exchange) transform(m jsonrpc.Message) (jsonrpc.Message, bool) {
	if !m.IsResponse() {
		return m, true
	}
	c := ex.pending[m.IDKey()]
	if c == nil {
		// The upstream answered something the client never asked. Forwarding
		// it unexamined would bypass every check below, so it is dropped.
		ex.p.logf("dropping upstream response with unknown id %s", m.IDKey())
		return m, false
	}
	c.responded = true
	out := ex.rewriteResponse(m, c)
	ex.finish(c, ex.status, "")
	return out, true
}

func (ex *exchange) rewriteResponse(m jsonrpc.Message, c *call) jsonrpc.Message {
	if m.Error != nil {
		return ex.redactError(m, c)
	}
	switch c.method {
	case "tools/list":
		return ex.filterToolList(m)
	case "tools/call":
		return ex.screenToolResult(m, c)
	case "initialize", "ping":
		return m
	default:
		// Other methods only reach here when a client's allowlist opts in
		// (resources/read, prompts/get, ...). Redact them; injection scoring
		// is limited to tool results.
		return ex.redactResult(m, c)
	}
}

// redactError redacts an error response's message and data.
func (ex *exchange) redactError(m jsonrpc.Message, c *call) jsonrpc.Message {
	findings := detect.Findings{}
	e := *m.Error
	e.Message, _ = ex.p.Redactor.String(e.Message)
	if len(e.Data) > 0 {
		if v, err := jsonrpc.DecodeValue(e.Data); err == nil {
			red, f := ex.p.Redactor.Value(v)
			findings.Merge(f)
			if raw, err := jsonrpc.Marshal(red); err == nil {
				e.Data = raw
			}
		}
	}
	if red, f := ex.p.Redactor.String(m.Error.Message); red != m.Error.Message {
		findings.Merge(f)
	}
	c.respRedactions = findings
	m.Error = &e
	return m
}

// redactResult redacts every string in a result.
func (ex *exchange) redactResult(m jsonrpc.Message, c *call) jsonrpc.Message {
	v, err := jsonrpc.DecodeValue(m.Result)
	if err != nil {
		return m
	}
	red, findings := ex.p.Redactor.Value(v)
	c.respRedactions = findings
	if raw, err := jsonrpc.Marshal(red); err == nil {
		m.Result = raw
	}
	return m
}

// screenToolResult is the response-side core: strip hidden characters, score
// the text for injection (flagging or withholding it), then redact secrets and
// PII. Scanning runs before redaction so a payload cannot hide from the
// scanner behind text the redactor would have replaced.
func (ex *exchange) screenToolResult(m jsonrpc.Message, c *call) jsonrpc.Message {
	v, err := jsonrpc.DecodeValue(m.Result)
	result, ok := v.(map[string]any)
	if err != nil || !ok {
		// A tools/call result that is not an object is not valid MCP; do not
		// forward something that cannot be inspected.
		return jsonrpc.NewErrorResponse(m.ID, jsonrpc.CodeInternalError, "upstream returned an invalid tool result")
	}
	result, c.injection = ex.p.Guard.Process(result)
	if c.injection.Blocked {
		raw, _ := jsonrpc.Marshal(result)
		m.Result = raw
		return m
	}
	red, findings := ex.p.Redactor.Value(result)
	c.respRedactions = findings
	raw, err := jsonrpc.Marshal(red)
	if err != nil {
		return jsonrpc.NewErrorResponse(m.ID, jsonrpc.CodeInternalError, "could not encode tool result")
	}
	m.Result = raw
	return m
}

// filterToolList removes tools the client may not call from a tools/list
// result, so a client never even learns they exist. Entries that are not
// objects with a string name are removed too.
func (ex *exchange) filterToolList(m jsonrpc.Message) jsonrpc.Message {
	if m.Error != nil || m.Result == nil {
		return m
	}
	v, err := jsonrpc.DecodeValue(m.Result)
	result, ok := v.(map[string]any)
	if err != nil || !ok {
		return m
	}
	tools, ok := result["tools"].([]any)
	if !ok {
		return m
	}
	kept := make([]any, 0, len(tools))
	for _, t := range tools {
		tool, ok := t.(map[string]any)
		if !ok {
			continue
		}
		name, ok := tool["name"].(string)
		if ok && ex.pr.Scopes.Allows(ex.up.name, name) {
			kept = append(kept, tool)
		}
	}
	result["tools"] = kept
	raw, err := jsonrpc.Marshal(result)
	if err != nil {
		return m
	}
	m.Result = raw
	return m
}
