package jsonrpc

import (
	"encoding/json"
	"fmt"
)

// Version is the only JSON-RPC version MCP speaks.
const Version = "2.0"

// Standard JSON-RPC error codes plus the two codes mcp-guard adds in the
// implementation-defined server error range.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	// CodeForbidden is returned when policy denies a method or tool call.
	CodeForbidden = -32003
	// CodeRateLimited is returned when a client exceeds its tool-call budget.
	CodeRateLimited = -32004
)

// Error is the JSON-RPC error object.
type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message)
}
