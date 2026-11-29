package proxy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func callBody(id int, tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, args)
}

func TestAllowedToolCallReachesUpstream(t *testing.T) {
	e := newEnv(t, envOptions{})
	body := readBody(t, e.do(e.reader(), callBody(1, "read_ticket", `{"id":"T-1"}`)))
	if !strings.Contains(body, "T-1") || strings.Contains(body, "-32003") {
		t.Errorf("body = %s", body)
	}
	if !slices.Equal(e.calledTools(), []string{"read_ticket"}) {
		t.Errorf("upstream calls = %v", e.calledTools())
	}
}

func TestForbiddenToolCallIsRefusedAndNeverForwarded(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, tool := range []string{"send_email", "delete_repo", "does_not_exist"} {
		body := readBody(t, e.do(e.reader(), callBody(2, tool, `{}`)))
		if !strings.Contains(body, `"code":-32003`) || !strings.Contains(body, "forbidden: tool not permitted for this client") || !strings.Contains(body, `"id":2`) {
			t.Errorf("%s: body = %s", tool, body)
		}
	}
	if len(e.calledTools()) != 0 {
		t.Errorf("forbidden calls reached the upstream: %v", e.calledTools())
	}
}

func TestDenyScopeBeatsWildcardAllow(t *testing.T) {
	e := newEnv(t, envOptions{})
	tok := e.admin()
	if body := readBody(t, e.do(tok, callBody(3, "delete_repo", `{"name":"prod"}`))); !strings.Contains(body, "-32003") {
		t.Errorf("deny rule ignored: %s", body)
	}
	if body := readBody(t, e.do(tok, callBody(4, "send_email", `{"to":"a@b.io","body":"hi"}`))); strings.Contains(body, "-32003") {
		t.Errorf("wildcard allow not honoured: %s", body)
	}
	if !slices.Equal(e.calledTools(), []string{"send_email"}) {
		t.Errorf("upstream calls = %v", e.calledTools())
	}
}

func TestToolCallWithoutNameIsInvalidParams(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"x"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":42}}`,
	} {
		if got := readBody(t, e.do(e.admin(), body)); !strings.Contains(got, "-32602") {
			t.Errorf("%s -> %s", body, got)
		}
	}
	if len(e.upstreamSaw()) != 0 {
		t.Error("malformed tools/call reached the upstream")
	}
}

func TestToolNameCannotSmuggleBypassViaCaseOrWhitespace(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, tool := range []string{"Delete_Repo", "delete_repo ", " delete_repo", "delete_repo\u0000"} {
		body := readBody(t, e.do(e.admin(), callBody(1, tool, `{}`)))
		if strings.Contains(body, "deleted") {
			t.Errorf("tool %q executed: %s", tool, body)
		}
	}
	for _, c := range e.calledTools() {
		if c == "delete_repo" {
			t.Error("delete_repo reached the upstream")
		}
	}
}

func TestToolCallAllowedInSSEMode(t *testing.T) {
	e := newEnv(t, envOptions{sse: true})
	body := readBody(t, e.do(e.reader(), callBody(1, "read_ticket", `{"id":"T-9"}`)))
	if !strings.Contains(body, "T-9") {
		t.Errorf("stream = %s", body)
	}
	body = readBody(t, e.do(e.reader(), callBody(2, "delete_repo", `{}`)))
	if !strings.Contains(body, "-32003") {
		t.Errorf("stream = %s", body)
	}
}
