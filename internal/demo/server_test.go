package demo

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func post(t *testing.T, s *Server, body string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestInitializeReturnsSessionAndEchoesVersion(t *testing.T) {
	s := New(false)
	w := post(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if w.Code != 200 || w.Header().Get("Mcp-Session-Id") == "" {
		t.Fatalf("status %d session %q", w.Code, w.Header().Get("Mcp-Session-Id"))
	}
	var resp struct {
		Result struct {
			ProtocolVersion string         `json:"protocolVersion"`
			Capabilities    map[string]any `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Result.ProtocolVersion != "2025-06-18" || resp.Result.Capabilities["tools"] == nil {
		t.Errorf("result = %+v", resp.Result)
	}
}

func TestToolsListNamesFourTools(t *testing.T) {
	w := post(t, New(false), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	var resp struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				Description string         `json:"description"`
				InputSchema map[string]any `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range resp.Result.Tools {
		names = append(names, tool.Name)
		if tool.Description == "" || tool.InputSchema["type"] != "object" {
			t.Errorf("tool %s is missing description or schema", tool.Name)
		}
	}
	if strings.Join(names, ",") != "search_docs,read_ticket,send_email,delete_repo" {
		t.Errorf("tools = %v", names)
	}
}

func TestPingNotificationsAndUnknownMethods(t *testing.T) {
	s := New(false)
	if w := post(t, s, `{"jsonrpc":"2.0","id":3,"method":"ping"}`); !strings.Contains(w.Body.String(), `"result":{}`) {
		t.Errorf("ping: %s", w.Body)
	}
	if w := post(t, s, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Errorf("notification: %d %q", w.Code, w.Body)
	}
	if w := post(t, s, `{"jsonrpc":"2.0","id":4,"result":{}}`); w.Code != http.StatusAccepted {
		t.Errorf("client response: %d", w.Code)
	}
	if w := post(t, s, `{"jsonrpc":"2.0","id":5,"method":"resources/list"}`); !strings.Contains(w.Body.String(), `"code":-32601`) {
		t.Errorf("unknown method: %s", w.Body)
	}
}

func TestBatchRequestsGetBatchResponse(t *testing.T) {
	w := post(t, New(false), `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"ping"}]`)
	var resps []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resps); err != nil || len(resps) != 2 {
		t.Errorf("got %v (%v)", resps, err)
	}
}

func TestSessionAndMethodHandling(t *testing.T) {
	s := New(false)
	if w := post(t, s, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, "Mcp-Session-Id", "wrong"); w.Code != http.StatusNotFound {
		t.Errorf("wrong session: %d", w.Code)
	}
	if w := post(t, s, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, "Mcp-Session-Id", s.sessionID); w.Code != 200 {
		t.Errorf("right session: %d", w.Code)
	}
	for method, want := range map[string]int{http.MethodGet: 405, http.MethodDelete: 200, http.MethodPut: 405} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(method, "/mcp", nil))
		if w.Code != want {
			t.Errorf("%s: %d, want %d", method, w.Code, want)
		}
	}
}

func TestInvalidBodies(t *testing.T) {
	s := New(false)
	for _, body := range []string{``, `{nope`, `{"jsonrpc":"1.0","method":"x"}`, `[]`} {
		w := post(t, s, body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"id":null`) {
			t.Errorf("%q: %d %s", body, w.Code, w.Body)
		}
	}
}
