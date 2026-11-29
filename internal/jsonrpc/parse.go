package jsonrpc

import (
	"bytes"
	"encoding/json"
)

// ParseBody decodes a POST body holding one message or a JSON array of
// messages (older Streamable HTTP clients batch). The bool reports a batch.
// Failures are *Error values with the matching JSON-RPC code.
func ParseBody(body []byte) ([]Message, bool, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, false, &Error{Code: CodeInvalidRequest, Message: "empty request body"}
	}
	if body[0] == '[' {
		var msgs []Message
		if err := json.Unmarshal(body, &msgs); err != nil {
			return nil, true, &Error{Code: CodeParseError, Message: "invalid JSON"}
		}
		if len(msgs) == 0 {
			return nil, true, &Error{Code: CodeInvalidRequest, Message: "empty batch"}
		}
		for i := range msgs {
			if err := msgs[i].validate(); err != nil {
				return nil, true, err
			}
		}
		return msgs, true, nil
	}
	var m Message
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, false, &Error{Code: CodeParseError, Message: "invalid JSON"}
	}
	if err := m.validate(); err != nil {
		return nil, false, err
	}
	return []Message{m}, false, nil
}

func (m *Message) validate() *Error {
	if m.JSONRPC != Version {
		return &Error{Code: CodeInvalidRequest, Message: `jsonrpc must be "2.0"`}
	}
	if m.Method == "" && !m.IsResponse() {
		return &Error{Code: CodeInvalidRequest, Message: "message has neither method nor result/error"}
	}
	return nil
}
