package proxy

import (
	"context"
	"io"
	"net/http"
)

// Headers copied from the client request to the upstream. Authorization is
// deliberately absent: the client's token is for the gateway, and the upstream
// gets only its own configured credential.
var forwardedRequestHeaders = []string{"Accept", "Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-Id"}

// Headers copied from the upstream response to the client.
var forwardedResponseHeaders = []string{"Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version", "Cache-Control"}

const defaultAccept = "application/json, text/event-stream"

// newUpstreamRequest builds the request to send upstream.
func (p *Proxy) newUpstreamRequest(ctx context.Context, r *http.Request, up upstream, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, r.Method, up.url, body)
	if err != nil {
		return nil, err
	}
	for _, h := range forwardedRequestHeaders {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	if r.Method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		if req.Header.Get("Accept") == "" {
			req.Header.Set("Accept", defaultAccept)
		}
	}
	if up.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+up.bearer)
	}
	return req, nil
}

func copyResponseHeaders(dst, src http.Header) {
	for _, h := range forwardedResponseHeaders {
		if v := src.Get(h); v != "" {
			dst.Set(h, v)
		}
	}
}

// flushWriter flushes after every write so streamed bytes reach the client
// promptly instead of waiting in a buffer.
type flushWriter struct {
	w http.ResponseWriter
	f http.Flusher
}

func (fw flushWriter) Write(b []byte) (int, error) {
	n, err := fw.w.Write(b)
	if fw.f != nil {
		fw.f.Flush()
	}
	return n, err
}

// relayWithoutBody forwards a GET or DELETE and streams the response back
// unchanged. GET opens the server-to-client SSE stream; its messages are
// passed through without inspection (see the README's limitations).
func (p *Proxy) relayWithoutBody(w http.ResponseWriter, r *http.Request, up upstream) {
	req, err := p.newUpstreamRequest(r.Context(), r, up, nil)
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
	if f != nil {
		f.Flush() // let the client see the stream open before the first event
	}
	_, _ = io.Copy(flushWriter{w, f}, resp.Body)
}
