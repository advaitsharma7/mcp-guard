package proxy

import (
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/advaitsharma7/mcp-guard/internal/jsonrpc"
	"github.com/advaitsharma7/mcp-guard/internal/sse"
)

// transform rewrites one upstream message on its way to the client. It
// reports false when the message must be dropped.
func (ex *exchange) transform(m jsonrpc.Message) (jsonrpc.Message, bool) {
	return m, true
}

// relay sends the upstream's response to the client, rewriting each message.
func (ex *exchange) relay(w http.ResponseWriter, resp *http.Response, batch bool) {
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch {
	case resp.StatusCode == http.StatusAccepted && len(ex.local) > 0:
		// The upstream had nothing to say about what was forwarded, but the
		// gateway has answers of its own.
		ex.respondLocally(w, batch)
	case mediaType == "text/event-stream":
		ex.relaySSE(w, resp)
	case mediaType == "application/json":
		ex.relayJSON(w, resp, batch)
	default:
		ex.relayOpaque(w, resp)
	}
}

// relayOpaque passes through responses that carry no JSON-RPC (202 Accepted,
// 404 for an unknown session, plain-text errors). The body is capped.
func (ex *exchange) relayOpaque(w http.ResponseWriter, resp *http.Response) {
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, ex.p.Config.MaxBodyBytes))
}

func (ex *exchange) relayJSON(w http.ResponseWriter, resp *http.Response, batch bool) {
	limit := ex.p.Config.MaxBodyBytes
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		writeRPCError(w, http.StatusBadGateway, nil, jsonrpc.CodeInternalError, "upstream response unreadable or too large")
		return
	}
	msgs, upstreamBatch, perr := jsonrpc.ParseBody(body)
	if perr != nil {
		writeRPCError(w, http.StatusBadGateway, nil, jsonrpc.CodeInternalError, "upstream returned invalid JSON-RPC")
		return
	}
	out := make([]jsonrpc.Message, 0, len(msgs)+len(ex.local))
	for _, m := range msgs {
		if rewritten, keep := ex.transform(m); keep {
			out = append(out, rewritten)
		}
	}
	out = append(out, ex.local...)
	copyResponseHeaders(w.Header(), resp.Header)
	writeMessages(w, resp.StatusCode, out, upstreamBatch || batch)
}

// relaySSE streams the upstream's events to the client, rewriting each JSON-RPC
// message and flushing as it goes.
func (ex *exchange) relaySSE(w http.ResponseWriter, resp *http.Response) {
	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	emit := func(ev *sse.Event) bool {
		if err := ev.Write(w); err != nil {
			return false
		}
		if flusher != nil {
			flusher.Flush()
		}
		return true
	}

	for _, m := range ex.local {
		data, _ := jsonrpc.Marshal(m)
		if !emit(&sse.Event{Data: string(data), HasData: true}) {
			return
		}
	}
	reader := sse.NewReader(resp.Body, int(ex.p.Config.MaxBodyBytes))
	for {
		ev, err := reader.Next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				ex.p.logf("sse relay ended: %v", err)
			}
			return
		}
		if ev.HasData && ev.Data != "" {
			rewritten, ok := ex.rewriteEventData(ev.Data)
			if !ok {
				continue // fail closed: unparseable data is not forwarded
			}
			ev.Data = rewritten
		}
		if !emit(ev) {
			return
		}
	}
}

// rewriteEventData runs the messages in one SSE data payload through transform.
func (ex *exchange) rewriteEventData(data string) (string, bool) {
	msgs, batch, err := jsonrpc.ParseBody([]byte(data))
	if err != nil {
		ex.p.logf("dropping SSE event with invalid JSON-RPC: %v", err)
		return "", false
	}
	out := make([]jsonrpc.Message, 0, len(msgs))
	for _, m := range msgs {
		if rewritten, keep := ex.transform(m); keep {
			out = append(out, rewritten)
		}
	}
	if len(out) == 0 {
		return "", false
	}
	var payload any = out
	if !batch {
		payload = out[0]
	}
	b, _ := jsonrpc.Marshal(payload)
	return string(b), true
}
