package proxy

import (
	"strings"
	"testing"
)

func TestArgumentsAreRedactedBeforeReachingUpstream(t *testing.T) {
	e := newEnv(t, envOptions{})
	args := `{"to":"jane.doe@example.com","subject":"creds","body":"key AKIAIOSFODNN7EXAMPLE ssn 123-45-6789","nested":{"password":"hunter2","list":["415-555-0132"]},"count":3}`
	body := readBody(t, e.do(e.admin(), callBody(1, "send_email", args)))
	if strings.Contains(body, "-32003") {
		t.Fatalf("call was refused: %s", body)
	}
	got := e.upstreamArgs()
	if len(got) != 1 {
		t.Fatalf("upstream saw %d calls", len(got))
	}
	for _, secret := range []string{"jane.doe@example.com", "AKIAIOSFODNN7EXAMPLE", "123-45-6789", "hunter2", "415-555-0132"} {
		if strings.Contains(got[0], secret) {
			t.Errorf("upstream received %q in %s", secret, got[0])
		}
	}
	for _, placeholder := range []string{"[REDACTED:email]", "[REDACTED:aws_access_key_id]", "[REDACTED:us_ssn]", "[REDACTED:generic_secret]", "[REDACTED:us_phone]"} {
		if !strings.Contains(got[0], placeholder) {
			t.Errorf("upstream args missing %s: %s", placeholder, got[0])
		}
	}
	if !strings.Contains(got[0], `"count":3`) || !strings.Contains(got[0], `"subject":"creds"`) {
		t.Errorf("non-sensitive values should be untouched: %s", got[0])
	}
}

func TestCleanArgumentsPassUnchanged(t *testing.T) {
	e := newEnv(t, envOptions{})
	readBody(t, e.do(e.admin(), callBody(1, "read_ticket", `{"id":"T-7"}`)))
	if got := e.upstreamArgs(); len(got) != 1 || got[0] != `{"id":"T-7"}` {
		t.Errorf("upstream args = %v", got)
	}
}

func TestRequestWithoutArgumentsStillWorks(t *testing.T) {
	e := newEnv(t, envOptions{})
	body := readBody(t, e.do(e.admin(), `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_ticket"}}`))
	if strings.Contains(body, "-3200") {
		t.Errorf("body = %s", body)
	}
}

func TestLargeNumbersInArgumentsSurviveRedaction(t *testing.T) {
	e := newEnv(t, envOptions{})
	readBody(t, e.do(e.admin(), callBody(1, "read_ticket", `{"id":"x","big":12345678901234567890}`)))
	if got := e.upstreamArgs(); len(got) != 1 || !strings.Contains(got[0], "12345678901234567890") {
		t.Errorf("number mangled: %v", got)
	}
}

func TestRequestRedactionAlsoAppliesInSSEMode(t *testing.T) {
	e := newEnv(t, envOptions{sse: true})
	readBody(t, e.do(e.admin(), callBody(1, "send_email", `{"to":"a@b.io","body":"x"}`)))
	if got := e.upstreamArgs(); len(got) != 1 || strings.Contains(got[0], "a@b.io") {
		t.Errorf("upstream args = %v", got)
	}
}
