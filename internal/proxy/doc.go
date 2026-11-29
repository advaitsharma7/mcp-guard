// Package proxy is the gateway's HTTP handler for /mcp/<upstream>. It
// authenticates the caller, applies tool-level policy to each JSON-RPC
// message, redacts and scans what crosses the boundary in both directions and
// records an audit entry per request.
//
// Both Streamable HTTP response forms are handled: a single JSON body, and a
// text/event-stream whose events are rewritten and flushed one at a time.
package proxy
