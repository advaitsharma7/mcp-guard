package jsonrpc

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Marshal encodes v without HTML escaping, so rewritten tool text stays
// readable, and without the encoder's trailing newline.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// DecodeValue decodes raw JSON into generic values, keeping numbers as
// json.Number so large integers survive a rewrite unchanged.
func DecodeValue(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// NewErrorResponse builds an error response for the request id. A nil or empty
// id is encoded as null, as JSON-RPC requires for unparseable requests.
func NewErrorResponse(id json.RawMessage, code int, message string) Message {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return Message{JSONRPC: Version, ID: id, Error: &Error{Code: code, Message: message}}
}

// Truncate shortens s for use in log fields and error messages.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}
