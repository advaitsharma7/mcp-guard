package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestEntryJSONShape(t *testing.T) {
	e := Entry{
		Time:      time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
		Event:     EventRequest,
		RequestID: "r1", ClientID: "agent", Upstream: "demo", Method: "tools/call", Tool: "search_docs",
		Decision:           DecisionFlagged,
		ResponseRedactions: map[string]int{"email": 1},
		InjectionScore:     5, InjectionSignals: []string{"instruction_override"},
		UpstreamStatus: 200, LatencyMS: 12.5, ArgsSHA256: HashBytes([]byte(`{"q":"x"}`)),
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, key := range []string{"ts", "event", "request_id", "client_id", "upstream", "method", "tool", "decision",
		"response_redactions", "injection_score", "injection_signals", "upstream_status", "latency_ms", "args_sha256"} {
		if _, ok := m[key]; !ok {
			t.Errorf("missing key %q in %s", key, raw)
		}
	}
	for _, key := range []string{"reason", "scopes", "request_redactions", "stripped_chars"} {
		if _, ok := m[key]; ok {
			t.Errorf("empty field %q should be omitted: %s", key, raw)
		}
	}
	if m["ts"] != "2026-11-28T12:00:00Z" {
		t.Errorf("ts = %v", m["ts"])
	}
}

func TestHashBytes(t *testing.T) {
	// SHA-256 of "abc" from FIPS 180-2.
	if got := HashBytes([]byte("abc")); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("hash = %s", got)
	}
	if strings.ToLower(HashBytes(nil)) != HashBytes(nil) {
		t.Error("hash should be lower-case hex")
	}
}
