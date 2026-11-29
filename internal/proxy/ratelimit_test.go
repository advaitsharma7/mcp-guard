package proxy

import (
	"slices"
	"strings"
	"testing"

	"github.com/advaitsharma7/mcp-guard/internal/ratelimit"
)

func TestToolCallsAreRateLimitedPerClient(t *testing.T) {
	// A refill rate this low means only the burst matters during the test.
	e := newEnv(t, envOptions{limiter: ratelimit.New(0.0001, 2)})
	tok := e.admin()
	var limited int
	for i := 1; i <= 4; i++ {
		body := readBody(t, e.do(tok, callBody(i, "read_ticket", `{"id":"1"}`)))
		if strings.Contains(body, `"code":-32004`) {
			limited++
			if !strings.Contains(body, "rate limit exceeded") {
				t.Errorf("unhelpful message: %s", body)
			}
		}
	}
	if limited != 2 {
		t.Errorf("%d calls were limited, want 2 of 4 with a burst of 2", limited)
	}
	if len(e.calledTools()) != 2 {
		t.Errorf("upstream ran %d calls, want 2", len(e.calledTools()))
	}
}

func TestRateLimitIsPerClientNotGlobal(t *testing.T) {
	e := newEnv(t, envOptions{limiter: ratelimit.New(0.0001, 1)})
	for _, tok := range []string{e.admin(), e.reader()} {
		if body := readBody(t, e.do(tok, callBody(1, "read_ticket", `{"id":"1"}`))); strings.Contains(body, "-32004") {
			t.Errorf("first call of each client should pass: %s", body)
		}
	}
}

func TestOnlyToolCallsConsumeRateLimit(t *testing.T) {
	e := newEnv(t, envOptions{limiter: ratelimit.New(0.0001, 1)})
	tok := e.admin()
	for i := 0; i < 5; i++ {
		if body := readBody(t, e.do(tok, pingBody)); strings.Contains(body, "-32004") {
			t.Fatalf("ping was rate limited: %s", body)
		}
	}
	if body := readBody(t, e.do(tok, callBody(1, "read_ticket", `{"id":"1"}`))); strings.Contains(body, "-32004") {
		t.Errorf("tools/call budget was spent by other methods: %s", body)
	}
}

func TestForbiddenCallsDoNotSpendRateLimitBudget(t *testing.T) {
	e := newEnv(t, envOptions{limiter: ratelimit.New(0.0001, 1)})
	tok := e.reader()
	for i := 0; i < 3; i++ {
		readBody(t, e.do(tok, callBody(i+1, "delete_repo", `{}`)))
	}
	body := readBody(t, e.do(tok, callBody(4, "read_ticket", `{"id":"1"}`)))
	if strings.Contains(body, "-32004") || !slices.Equal(e.calledTools(), []string{"read_ticket"}) {
		t.Errorf("denied calls consumed the budget: %s", body)
	}
}
