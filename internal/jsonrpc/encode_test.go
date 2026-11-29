package jsonrpc

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMarshalKeepsHTMLUnescaped(t *testing.T) {
	out, err := Marshal(map[string]string{"t": "<|im_start|> & more"})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"t":"<|im_start|> & more"}` {
		t.Errorf("got %s", out)
	}
}

func TestDecodeValuePreservesLargeNumbers(t *testing.T) {
	v, err := DecodeValue([]byte(`{"n":12345678901234567890}`))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := Marshal(v)
	if string(out) != `{"n":12345678901234567890}` {
		t.Errorf("number changed: %s", out)
	}
}

func TestNewErrorResponse(t *testing.T) {
	withID := NewErrorResponse(json.RawMessage(`7`), CodeForbidden, "no")
	out, _ := Marshal(withID)
	if string(out) != `{"jsonrpc":"2.0","id":7,"error":{"code":-32003,"message":"no"}}` {
		t.Errorf("got %s", out)
	}
	noID := NewErrorResponse(nil, CodeParseError, "bad")
	out, _ = Marshal(noID)
	if !strings.Contains(string(out), `"id":null`) {
		t.Errorf("missing null id: %s", out)
	}
}

func TestTruncate(t *testing.T) {
	if Truncate("short", 10) != "short" {
		t.Error("short string changed")
	}
	if got := Truncate("abcdefghij", 4); got != "abcd..." {
		t.Errorf("got %q", got)
	}
}
