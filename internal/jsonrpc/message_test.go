package jsonrpc

import (
	"encoding/json"
	"testing"
)

func TestClassification(t *testing.T) {
	tests := []struct {
		name                     string
		raw                      string
		request, notify, respond bool
	}{
		{"request", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, true, false, false},
		{"string id request", `{"jsonrpc":"2.0","id":"a","method":"ping"}`, true, false, false},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, false, true, false},
		{"result", `{"jsonrpc":"2.0","id":1,"result":{}}`, false, false, true},
		{"null result", `{"jsonrpc":"2.0","id":1,"result":null}`, false, false, true},
		{"error", `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"x"}}`, false, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var m Message
			if err := json.Unmarshal([]byte(tc.raw), &m); err != nil {
				t.Fatal(err)
			}
			if m.IsRequest() != tc.request || m.IsNotification() != tc.notify || m.IsResponse() != tc.respond {
				t.Errorf("got request=%v notification=%v response=%v", m.IsRequest(), m.IsNotification(), m.IsResponse())
			}
		})
	}
}

func TestIDKey(t *testing.T) {
	var a, b, c Message
	_ = json.Unmarshal([]byte(`{"id": 1}`), &a)
	_ = json.Unmarshal([]byte(`{"id":1}`), &b)
	_ = json.Unmarshal([]byte(`{"id":"1"}`), &c)
	if a.IDKey() != b.IDKey() {
		t.Errorf("whitespace changed key: %q vs %q", a.IDKey(), b.IDKey())
	}
	if b.IDKey() == c.IDKey() {
		t.Error("numeric and string ids must not collide")
	}
}

func TestErrorDataRoundTrips(t *testing.T) {
	var m Message
	raw := `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom","data":{"detail":[1,2]}}}`
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	out, err := Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != raw {
		t.Errorf("got  %s\nwant %s", out, raw)
	}
}
