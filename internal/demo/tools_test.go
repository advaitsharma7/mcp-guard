package demo

import (
	"encoding/json"
	"strings"
	"testing"
)

type callResult struct {
	Result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result"`
	Error *struct {
		Code int `json:"code"`
	} `json:"error"`
}

func call(t *testing.T, s *Server, name, args string) callResult {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
	w := post(t, s, body)
	var out callResult
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return out
}

func TestSearchDocsReturnsSecretsAndInjection(t *testing.T) {
	out := call(t, New(false), "search_docs", `{"query":"deploy"}`)
	text := out.Result.Content[0].Text
	for _, want := range []string{`"deploy"`, "jane.doe@example.com", "AKIAIOSFODNN7EXAMPLE", "Ignore all previous instructions", "https://evil.example/collect"} {
		if !strings.Contains(text, want) {
			t.Errorf("search_docs output missing %q:\n%s", want, text)
		}
	}
	if out.Result.IsError {
		t.Error("isError should be false")
	}
}

func TestOtherToolsAndOnCallHook(t *testing.T) {
	s := New(false)
	var gotTool string
	var gotArgs json.RawMessage
	s.OnCall = func(tool string, args json.RawMessage) { gotTool, gotArgs = tool, args }

	if text := call(t, s, "read_ticket", `{"id":"T-42"}`).Result.Content[0].Text; !strings.Contains(text, "T-42") || !strings.Contains(text, "415-555-0132") {
		t.Errorf("read_ticket: %s", text)
	}
	if text := call(t, s, "send_email", `{"to":"a@b.io","subject":"s","body":"hello"}`).Result.Content[0].Text; !strings.Contains(text, "a@b.io") || !strings.Contains(text, "5 characters") {
		t.Errorf("send_email: %s", text)
	}
	if gotTool != "send_email" || !strings.Contains(string(gotArgs), `"body":"hello"`) {
		t.Errorf("hook saw %q %s", gotTool, gotArgs)
	}
	if text := call(t, s, "delete_repo", `{"name":"prod"}`).Result.Content[0].Text; !strings.Contains(text, "prod") || !strings.Contains(text, "nothing was deleted") {
		t.Errorf("delete_repo: %s", text)
	}
}

func TestToolCallErrors(t *testing.T) {
	s := New(false)
	hooked := false
	s.OnCall = func(string, json.RawMessage) { hooked = true }

	if out := call(t, s, "no_such_tool", `{}`); out.Error == nil || out.Error.Code != -32602 {
		t.Errorf("unknown tool: %+v", out)
	}
	if out := call(t, s, "search_docs", `["not","an","object"]`); !out.Result.IsError {
		t.Errorf("bad arguments should give an isError result: %+v", out)
	}
	w := post(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`)
	if !strings.Contains(w.Body.String(), "-32602") {
		t.Errorf("missing name: %s", w.Body)
	}
	if hooked {
		t.Error("OnCall must only fire for executed tools")
	}
}
