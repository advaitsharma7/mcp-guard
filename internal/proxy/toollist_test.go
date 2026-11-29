package proxy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const listBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

func listedTools(t *testing.T, body string) []string {
	t.Helper()
	var resp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	var names []string
	for _, tool := range resp.Result.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestToolsListShowsOnlyPermittedTools(t *testing.T) {
	e := newEnv(t, envOptions{})
	got := listedTools(t, readBody(t, e.do(e.reader(), listBody)))
	if !slices.Equal(got, []string{"search_docs", "read_ticket"}) {
		t.Errorf("reader sees %v", got)
	}
	got = listedTools(t, readBody(t, e.do(e.admin(), listBody)))
	if !slices.Equal(got, []string{"search_docs", "read_ticket", "send_email"}) {
		t.Errorf("admin sees %v (delete_repo is denied)", got)
	}
}

func TestToolsListFilteringInSSEMode(t *testing.T) {
	e := newEnv(t, envOptions{sse: true})
	body := readBody(t, e.do(e.reader(), listBody))
	if containsAny(body, "send_email", "delete_repo") || !containsAny(body, "search_docs") {
		t.Errorf("stream = %s", body)
	}
}

func TestToolsListFilteringInBatch(t *testing.T) {
	e := newEnv(t, envOptions{})
	body := readBody(t, e.do(e.reader(), `[`+listBody+`,{"jsonrpc":"2.0","id":2,"method":"ping"}]`))
	var msgs []json.RawMessage
	if err := json.Unmarshal([]byte(body), &msgs); err != nil || len(msgs) != 2 {
		t.Fatalf("%v: %s", err, body)
	}
	if containsAny(body, "delete_repo", "send_email") {
		t.Errorf("batch leaked tools: %s", body)
	}
}

func TestToolsListWithNoPermittedToolsIsEmptyArrayNotNull(t *testing.T) {
	e := newEnv(t, envOptions{mutate: func(c *configT) { c.Clients[0].Scopes = []string{"tools:demo/nothing"} }})
	body := readBody(t, e.do(e.reader(), listBody))
	if !containsAny(body, `"tools":[]`) {
		t.Errorf("body = %s", body)
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
