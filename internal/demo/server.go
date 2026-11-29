package demo

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"

	"github.com/advaitsharma7/mcp-guard/internal/jsonrpc"
)

const (
	defaultProtocolVersion = "2025-03-26"
	maxBody                = 1 << 20
)

// Server is the demo MCP server. Use New to create one.
type Server struct {
	// SSE makes the server answer POSTs with text/event-stream instead of a
	// single JSON body.
	SSE bool
	// OnCall, when set, is told about every tools/call the server executes.
	// Tests use it to see what actually reached the upstream.
	OnCall func(tool string, arguments json.RawMessage)

	sessionID string
}

// New returns a Server with a fresh session id.
func New(sse bool) *Server {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	return &Server{SSE: sse, sessionID: hex.EncodeToString(id)}
}

// ServeHTTP implements the Streamable HTTP endpoint.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		s.handlePost(w, r)
	case http.MethodDelete:
		w.WriteHeader(http.StatusOK)
	default:
		// This server never pushes unsolicited messages, so there is no GET stream.
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request) {
	if id := r.Header.Get("Mcp-Session-Id"); id != "" && id != s.sessionID {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	msgs, batch, perr := jsonrpc.ParseBody(body)
	if perr != nil {
		code := jsonrpc.CodeParseError
		if e, ok := perr.(*jsonrpc.Error); ok {
			code = e.Code
		}
		s.reply(w, []jsonrpc.Message{jsonrpc.NewErrorResponse(nil, code, perr.Error())}, false, http.StatusBadRequest)
		return
	}

	var responses []jsonrpc.Message
	for i := range msgs {
		if msgs[i].IsRequest() {
			responses = append(responses, s.dispatch(w, &msgs[i]))
		}
	}
	if len(responses) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	s.reply(w, responses, batch, http.StatusOK)
}

// dispatch answers one request.
func (s *Server) dispatch(w http.ResponseWriter, m *jsonrpc.Message) jsonrpc.Message {
	switch m.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", s.sessionID)
		return result(m, s.initializeResult(m))
	case "ping":
		return result(m, map[string]any{})
	case "tools/list":
		return result(m, map[string]any{"tools": toolDefinitions()})
	case "tools/call":
		return s.callTool(m)
	default:
		return jsonrpc.NewErrorResponse(m.ID, jsonrpc.CodeMethodNotFound, "method not found: "+m.Method)
	}
}

func (s *Server) initializeResult(m *jsonrpc.Message) map[string]any {
	version := defaultProtocolVersion
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(m.Params, &p) == nil && p.ProtocolVersion != "" {
		version = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "demo-mcp-server", "version": "0.1.0"},
	}
}

func result(req *jsonrpc.Message, v any) jsonrpc.Message {
	raw, err := jsonrpc.Marshal(v)
	if err != nil {
		return jsonrpc.NewErrorResponse(req.ID, jsonrpc.CodeInternalError, "encode result")
	}
	return jsonrpc.Message{JSONRPC: jsonrpc.Version, ID: req.ID, Result: raw}
}

// reply writes responses as one JSON body.
func (s *Server) reply(w http.ResponseWriter, responses []jsonrpc.Message, batch bool, status int) {
	var payload any = responses[0]
	if batch {
		payload = responses
	}
	body, _ := jsonrpc.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
