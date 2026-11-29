package proxy

import (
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
	switch c.method {
	case "tools/list":
		return ex.filterToolList(m), true
	}
	return m, true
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
