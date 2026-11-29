package proxy

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/sse"
)

// streamingUpstream sends one event, waits for release, then sends another.
func streamingUpstream(release <-chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		f := w.(http.Flusher)
		_, _ = w.Write([]byte("id: 1\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"data\":\"first\"}}\n\n"))
		f.Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte("id: 2\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"))
		f.Flush()
	})
}

func TestSSEEventsAreFlushedAsTheyArrive(t *testing.T) {
	release := make(chan struct{})
	e := newEnv(t, envOptions{handler: streamingUpstream(release)})
	resp := e.do(e.admin(), pingBody)

	rd := sse.NewReader(resp.Body, 1<<16)
	got := make(chan *sse.Event, 1)
	go func() {
		ev, _ := rd.Next()
		got <- ev
	}()
	select {
	case ev := <-got:
		if ev == nil || ev.ID != "1" || !strings.Contains(ev.Data, "first") {
			t.Fatalf("first event = %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first event was held back until the stream ended; the proxy is buffering")
	}
	close(release)
	ev, err := rd.Next()
	if err != nil || ev.ID != "2" || !strings.Contains(ev.Data, `"id":1`) {
		t.Errorf("second event = %+v (%v)", ev, err)
	}
}

func TestSSEEventFieldsArePreserved(t *testing.T) {
	e := newEnv(t, envOptions{handler: fixedUpstream("text/event-stream",
		": keep-alive\n\nid: 5\nretry: 2000\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n")})
	body := readBody(t, e.do(e.admin(), pingBody))
	for _, want := range []string{": keep-alive", "id: 5", "retry: 2000", "event: message"} {
		if !strings.Contains(body, want) {
			t.Errorf("stream lost %q: %q", want, body)
		}
	}
}

func TestClientDisconnectCancelsUpstreamRequest(t *testing.T) {
	cancelled := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(cancelled)
	})
	e := newEnv(t, envOptions{handler: h})

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.server.URL+"/mcp/demo", strings.NewReader(pingBody))
	req.Header.Set("Authorization", "Bearer "+e.admin())
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	cancel()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream request was not cancelled when the client went away")
	}
}

func TestOversizedSSEEventEndsTheStream(t *testing.T) {
	huge := "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"pad\":\"" + strings.Repeat("x", 4000) + "\"}}\n\n"
	e := newEnv(t, envOptions{
		mutate:  func(c *configT) { c.MaxBodyBytes = 1024 },
		handler: fixedUpstream("text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n"+huge),
	})
	body := readBody(t, e.do(e.admin(), pingBody))
	if strings.Contains(body, "xxxx") {
		t.Errorf("oversized event was forwarded: %.200s", body)
	}
}

func TestGetStreamPassesThroughWithSessionHeaders(t *testing.T) {
	var sawAccept, sawSession, sawLastID string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAccept, sawSession, sawLastID = r.Header.Get("Accept"), r.Header.Get("Mcp-Session-Id"), r.Header.Get("Last-Event-Id")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("id: 9\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n"))
	})
	e := newEnv(t, envOptions{handler: h})
	resp := e.doTo("/mcp/demo", http.MethodGet, e.admin(), "", "Accept", "text/event-stream", "Mcp-Session-Id", "s-1", "Last-Event-Id", "8")
	body := readBody(t, resp)
	if !strings.Contains(body, "list_changed") || sawAccept != "text/event-stream" || sawSession != "s-1" || sawLastID != "8" {
		t.Errorf("body %q accept %q session %q last-id %q", body, sawAccept, sawSession, sawLastID)
	}
}
