package demo

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/advaitsharma7/mcp-guard/internal/sse"
)

func postSSE(t *testing.T, s *Server, body, accept string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", accept)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestSSEModeStreamsNotificationThenResponse(t *testing.T) {
	w := postSSE(t, New(true), `{"jsonrpc":"2.0","id":7,"method":"ping"}`, "application/json, text/event-stream")
	if ct := w.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type = %q", ct)
	}
	rd := sse.NewReader(w.Body, 1<<16)
	first, err := rd.Next()
	if err != nil || !strings.Contains(first.Data, "notifications/message") || first.ID != "1" {
		t.Fatalf("first event = %+v (%v)", first, err)
	}
	second, err := rd.Next()
	if err != nil || !strings.Contains(second.Data, `"id":7`) || second.ID != "2" {
		t.Fatalf("second event = %+v (%v)", second, err)
	}
}

func TestSSEModeFallsBackToJSONWhenClientCannotStream(t *testing.T) {
	w := postSSE(t, New(true), `{"jsonrpc":"2.0","id":7,"method":"ping"}`, "application/json")
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type = %q", ct)
	}
}

func TestJSONModeIgnoresStreamingAccept(t *testing.T) {
	w := postSSE(t, New(false), `{"jsonrpc":"2.0","id":7,"method":"ping"}`, "application/json, text/event-stream")
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type = %q", ct)
	}
}

func TestSSEModeStreamsEveryBatchResponse(t *testing.T) {
	body := `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]`
	w := postSSE(t, New(true), body, "text/event-stream")
	if got := strings.Count(w.Body.String(), "data: "); got != 3 {
		t.Errorf("got %d data lines, want 3 (notification + 2 responses):\n%s", got, w.Body)
	}
}

func TestSSEModeStillReturnsNoBodyForNotifications(t *testing.T) {
	w := postSSE(t, New(true), `{"jsonrpc":"2.0","method":"notifications/initialized"}`, "text/event-stream")
	if w.Code != 202 || w.Body.Len() != 0 {
		t.Errorf("status %d body %q", w.Code, w.Body)
	}
}
