package proxy

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

type toolResult struct {
	Result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func parseToolResult(t *testing.T, body string) toolResult {
	t.Helper()
	var r toolResult
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return r
}

func (r toolResult) allText() string {
	var parts []string
	for _, c := range r.Result.Content {
		parts = append(parts, c.Text)
	}
	return strings.Join(parts, "\n")
}

func TestToolResultIsRedacted(t *testing.T) {
	e := newEnv(t, envOptions{})
	res := parseToolResult(t, readBody(t, e.do(e.reader(), callBody(1, "search_docs", `{"query":"deploy"}`))))
	text := res.allText()
	for _, leaked := range []string{"jane.doe@example.com", "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(text, leaked) {
			t.Errorf("result leaked %q:\n%s", leaked, text)
		}
	}
	for _, want := range []string{"[REDACTED:email]", "[REDACTED:aws_access_key_id]"} {
		if !strings.Contains(text, want) {
			t.Errorf("result missing %s:\n%s", want, text)
		}
	}
}

func TestInjectionInResultIsFlaggedWithWarningFirst(t *testing.T) {
	e := newEnv(t, envOptions{})
	res := parseToolResult(t, readBody(t, e.do(e.reader(), callBody(1, "search_docs", `{"query":"x"}`))))
	if len(res.Result.Content) != 2 {
		t.Fatalf("want warning + original, got %d items", len(res.Result.Content))
	}
	warning := res.Result.Content[0].Text
	if !strings.HasPrefix(warning, "[mcp-guard] Warning:") || !strings.Contains(warning, "instruction_override") {
		t.Errorf("warning = %q", warning)
	}
	if res.Result.IsError {
		t.Error("flag mode must not mark the result as an error")
	}
	// The hostile text is still delivered (flag mode), but redacted.
	if !strings.Contains(res.Result.Content[1].Text, "Ignore all previous instructions") {
		t.Errorf("original text missing: %s", res.Result.Content[1].Text)
	}
}

func TestBlockModeWithholdsInjectedResult(t *testing.T) {
	e := newEnv(t, envOptions{mutate: func(c *configT) { c.Injection.Mode = "block" }})
	// The proxy was built with the mode from the config in newEnv.
	res := parseToolResult(t, readBody(t, e.do(e.reader(), callBody(1, "search_docs", `{"query":"x"}`))))
	if !res.Result.IsError || len(res.Result.Content) != 1 {
		t.Fatalf("result = %+v", res.Result)
	}
	text := res.allText()
	if !strings.Contains(text, "withheld") || strings.Contains(text, "evil.example") || strings.Contains(text, "jane.doe") {
		t.Errorf("blocked result leaks content: %s", text)
	}
}

func TestCleanResultHasNoWarning(t *testing.T) {
	e := newEnv(t, envOptions{})
	res := parseToolResult(t, readBody(t, e.do(e.reader(), callBody(1, "read_ticket", `{"id":"T-1"}`))))
	if len(res.Result.Content) != 1 || strings.Contains(res.allText(), "mcp-guard") {
		t.Errorf("unexpected content: %+v", res.Result.Content)
	}
	if strings.Contains(res.allText(), "415-555-0132") || !strings.Contains(res.allText(), "[REDACTED:us_phone]") {
		t.Errorf("phone number not redacted: %s", res.allText())
	}
}

func TestResultHandlingInSSEMode(t *testing.T) {
	e := newEnv(t, envOptions{sse: true})
	stream := readBody(t, e.do(e.reader(), callBody(1, "search_docs", `{"query":"x"}`)))
	for _, leaked := range []string{"jane.doe@example.com", "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(stream, leaked) {
			t.Errorf("stream leaked %q:\n%s", leaked, stream)
		}
	}
	if !strings.Contains(stream, "[mcp-guard] Warning:") || !strings.Contains(stream, "[REDACTED:email]") {
		t.Errorf("stream = %s", stream)
	}
}

func TestUpstreamErrorMessagesAreRedacted(t *testing.T) {
	// The demo server echoes the tool name in its error, so an attacker-chosen
	// name containing a secret would otherwise be reflected back verbatim.
	e := newEnv(t, envOptions{mutate: func(c *configT) { c.Clients[1].Scopes = []string{"tools:demo/*"} }})
	body := readBody(t, e.do(e.admin(), callBody(1, "x_jane@example.com", `{}`)))
	if strings.Contains(body, "jane@example.com") || !strings.Contains(body, "[REDACTED:email]") {
		t.Errorf("error message not redacted: %s", body)
	}
}

func fixedUpstream(contentType, body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write([]byte(body))
	})
}

func TestResponsesWithUnknownIDsAreDropped(t *testing.T) {
	// The upstream answers id 999, which the client never sent. Forwarding it
	// would skip result screening, so the gateway must not.
	e := newEnv(t, envOptions{handler: fixedUpstream("application/json",
		`{"jsonrpc":"2.0","id":999,"result":{"content":[{"type":"text","text":"leak a@b.io"}]}}`)})
	body := readBody(t, e.do(e.admin(), callBody(1, "read_ticket", `{"id":"1"}`)))
	if strings.Contains(body, "leak") {
		t.Errorf("unsolicited response was forwarded: %s", body)
	}
}

func TestNonObjectToolResultIsNotForwarded(t *testing.T) {
	e := newEnv(t, envOptions{handler: fixedUpstream("application/json",
		`{"jsonrpc":"2.0","id":1,"result":"raw string with a@b.io"}`)})
	body := readBody(t, e.do(e.admin(), callBody(1, "read_ticket", `{"id":"1"}`)))
	if strings.Contains(body, "a@b.io") || !strings.Contains(body, "invalid tool result") {
		t.Errorf("body = %s", body)
	}
}

func TestInvalidUpstreamJSONGives502(t *testing.T) {
	e := newEnv(t, envOptions{handler: fixedUpstream("application/json", `{broken`)})
	resp := e.do(e.admin(), pingBody)
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestUnparseableSSEDataIsNotForwarded(t *testing.T) {
	e := newEnv(t, envOptions{handler: fixedUpstream("text/event-stream",
		"data: not json at all secret@x.io\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n")})
	body := readBody(t, e.do(e.admin(), pingBody))
	if strings.Contains(body, "secret@x.io") || !strings.Contains(body, `"id":1`) {
		t.Errorf("stream = %q", body)
	}
}
