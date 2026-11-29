package jsonrpc

import (
	"errors"
	"testing"
)

func TestParseBodyShapes(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		wantLen   int
		wantBatch bool
	}{
		{"single", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 1, false},
		{"surrounding whitespace", " \n{\"jsonrpc\":\"2.0\",\"method\":\"x\"}\n", 1, false},
		{"batch", `[{"jsonrpc":"2.0","id":1,"method":"a"},{"jsonrpc":"2.0","method":"b"}]`, 2, true},
		{"batch of one", `[{"jsonrpc":"2.0","id":1,"method":"a"}]`, 1, true},
		{"client response", `{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`, 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msgs, batch, err := ParseBody([]byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if len(msgs) != tc.wantLen || batch != tc.wantBatch {
				t.Errorf("got len=%d batch=%v", len(msgs), batch)
			}
		})
	}
}

func TestParseBodyErrors(t *testing.T) {
	tests := []struct {
		name string
		body string
		code int
	}{
		{"empty", ``, CodeInvalidRequest},
		{"not json", `{nope`, CodeParseError},
		{"bad batch json", `[{"jsonrpc":`, CodeParseError},
		{"empty batch", `[]`, CodeInvalidRequest},
		{"wrong version", `{"jsonrpc":"1.0","id":1,"method":"x"}`, CodeInvalidRequest},
		{"missing version", `{"id":1,"method":"x"}`, CodeInvalidRequest},
		{"no method or result", `{"jsonrpc":"2.0","id":1}`, CodeInvalidRequest},
		{"bad member in batch", `[{"jsonrpc":"2.0","method":"x"},{"jsonrpc":"2.0"}]`, CodeInvalidRequest},
		{"scalar", `42`, CodeParseError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ParseBody([]byte(tc.body))
			var rpcErr *Error
			if !errors.As(err, &rpcErr) || rpcErr.Code != tc.code {
				t.Fatalf("got %v, want code %d", err, tc.code)
			}
		})
	}
}
