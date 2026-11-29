package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Event kinds.
const (
	EventRequest = "request"
	EventToken   = "token"
)

// Decisions. Requests are allowed, denied, blocked (result withheld) or
// flagged (allowed with an injection warning); token requests are granted or
// denied.
const (
	DecisionAllowed = "allowed"
	DecisionDenied  = "denied"
	DecisionBlocked = "blocked"
	DecisionFlagged = "flagged"
	DecisionGranted = "granted"
)

// Entry is one audit record.
type Entry struct {
	Time      time.Time `json:"ts"`
	Event     string    `json:"event"`
	RequestID string    `json:"request_id,omitempty"`
	ClientID  string    `json:"client_id,omitempty"`
	Upstream  string    `json:"upstream,omitempty"`
	Method    string    `json:"method,omitempty"`
	Tool      string    `json:"tool,omitempty"`
	Decision  string    `json:"decision"`
	// Reason says why a request or token was denied; it is a fixed phrase
	// or OAuth error code, never user data.
	Reason string   `json:"reason,omitempty"`
	Scopes []string `json:"scopes,omitempty"`

	RequestRedactions  map[string]int `json:"request_redactions,omitempty"`
	ResponseRedactions map[string]int `json:"response_redactions,omitempty"`

	InjectionScore   int      `json:"injection_score,omitempty"`
	InjectionSignals []string `json:"injection_signals,omitempty"`
	// StrippedChars counts invisible characters removed from a result.
	StrippedChars int `json:"stripped_chars,omitempty"`

	UpstreamStatus int     `json:"upstream_status,omitempty"`
	LatencyMS      float64 `json:"latency_ms,omitempty"`
	// ArgsSHA256 identifies the arguments of a tools/call without storing them.
	ArgsSHA256 string `json:"args_sha256,omitempty"`
}

// HashBytes returns the hex SHA-256 of b.
func HashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
