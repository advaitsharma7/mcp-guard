package proxy

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestMethodAllowlistRejectsRequests(t *testing.T) {
	e := newEnv(t, envOptions{})
	resp := e.do(e.admin(), `{"jsonrpc":"2.0","id":5,"method":"resources/list"}`)
	body := readBody(t, resp)
	if resp.StatusCode != 200 || !strings.Contains(body, `"code":-32003`) || !strings.Contains(body, `"id":5`) {
		t.Errorf("status %d body %s", resp.StatusCode, body)
	}
}

func TestDisallowedNotificationIsDroppedWith202(t *testing.T) {
	e := newEnv(t, envOptions{})
	resp := e.do(e.admin(), `{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`)
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestPerClientMethodAllowlistCanOptIn(t *testing.T) {
	e := newEnv(t, envOptions{mutate: func(c *configT) {
		c.Clients[1].AllowedMethods = []string{"resources/*", "initialize"}
	}})
	// The demo upstream does not implement resources, so a forwarded request
	// comes back as method-not-found from the upstream rather than -32003.
	body := readBody(t, e.do(e.admin(), `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`))
	if !strings.Contains(body, "-32601") {
		t.Errorf("allowed method was not forwarded: %s", body)
	}
	body = readBody(t, e.do(e.admin(), pingBody))
	if !strings.Contains(body, "-32003") {
		t.Errorf("ping is not in the custom list and should be denied: %s", body)
	}
}

func TestMalformedBodiesGet400(t *testing.T) {
	e := newEnv(t, envOptions{})
	tok := e.admin()
	for _, body := range []string{`{nope`, `{"jsonrpc":"1.0","id":1,"method":"ping"}`, `[]`, `42`} {
		resp := e.do(tok, body)
		if resp.StatusCode != 400 || !strings.Contains(readBody(t, resp), `"id":null`) {
			t.Errorf("%q: status %d", body, resp.StatusCode)
		}
	}
}

func TestOversizeBodyGets413(t *testing.T) {
	e := newEnv(t, envOptions{mutate: func(c *configT) { c.MaxBodyBytes = 256 }})
	big := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("x", 1000) + `"}}`
	resp := e.do(e.admin(), big)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(readBody(t, resp), "too large") {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if len(e.upstreamSaw()) != 0 {
		t.Error("oversize request reached the upstream")
	}
}

func TestBatchMixesGatewayErrorsWithUpstreamAnswers(t *testing.T) {
	e := newEnv(t, envOptions{})
	body := `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"resources/list"},{"jsonrpc":"2.0","method":"notifications/initialized"}]`
	resp := e.do(e.admin(), body)
	var msgs []struct {
		ID    int `json:"id"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(readBody(t, resp)), &msgs); err != nil || len(msgs) != 2 {
		t.Fatalf("got %v (%v)", msgs, err)
	}
	byID := map[int]bool{}
	for _, m := range msgs {
		byID[m.ID] = m.Error != nil
	}
	if byID[1] || !byID[2] {
		t.Errorf("responses = %v (id 1 should succeed, id 2 should be a gateway error)", byID)
	}
}

func TestBatchWhereEverythingIsDeniedNeverContactsUpstream(t *testing.T) {
	e := newEnv(t, envOptions{})
	resp := e.do(e.admin(), `[{"jsonrpc":"2.0","id":1,"method":"prompts/list"},{"jsonrpc":"2.0","id":2,"method":"resources/list"}]`)
	var msgs []json.RawMessage
	if err := json.Unmarshal([]byte(readBody(t, resp)), &msgs); err != nil || len(msgs) != 2 {
		t.Errorf("got %v (%v)", msgs, err)
	}
	if len(e.upstreamSaw()) != 0 {
		t.Error("request reached the upstream")
	}
}

func TestSSEResponsesAreStreamedThroughTheRewriter(t *testing.T) {
	e := newEnv(t, envOptions{sse: true})
	resp := e.do(e.admin(), pingBody)
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type = %q", ct)
	}
	body := readBody(t, resp)
	if !strings.Contains(body, "notifications/message") || !strings.Contains(body, `"id":1`) {
		t.Errorf("stream = %q", body)
	}
}

func TestGatewayErrorsAreMergedIntoSSEStream(t *testing.T) {
	e := newEnv(t, envOptions{sse: true})
	body := `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"resources/list"}]`
	got := readBody(t, e.do(e.admin(), body))
	if !strings.Contains(got, `"code":-32003`) || !strings.Contains(got, `"id":1`) {
		t.Errorf("stream = %q", got)
	}
}
