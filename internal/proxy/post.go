package proxy

import (
	"bytes"
	"io"
	"net/http"

	"github.com/advaitsharma7/mcp-guard/internal/jsonrpc"
)

// handlePost forwards a JSON-RPC POST to the upstream.
func (p *Proxy) handlePost(w http.ResponseWriter, r *http.Request, up upstream, pr *principal, reqID string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, p.Config.MaxBodyBytes))
	if err != nil {
		writeRPCError(w, http.StatusRequestEntityTooLarge, nil, jsonrpc.CodeInvalidRequest, "request body too large")
		return
	}
	req, err := p.newUpstreamRequest(r.Context(), r, up, bytes.NewReader(body))
	if err != nil {
		p.badGateway(w, err)
		return
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		p.badGateway(w, err)
		return
	}
	defer resp.Body.Close()
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	f, _ := w.(http.Flusher)
	_, _ = io.Copy(flushWriter{w, f}, resp.Body)
}

// writeRPCError writes a single JSON-RPC error response with the HTTP status.
func writeRPCError(w http.ResponseWriter, status int, id []byte, code int, message string) {
	body, _ := jsonrpc.Marshal(jsonrpc.NewErrorResponse(id, code, message))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
