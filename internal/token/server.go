package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/advaitsharma7/mcp-guard/internal/config"
)

// Event describes one token request outcome, for audit and metrics.
type Event struct {
	// ClientID is the client the request claimed to be; it is only trusted
	// when Granted is true.
	ClientID string
	Granted  bool
	Scopes   []string
	// Reason is the OAuth error code when the request was denied.
	Reason string
}

// Server is the OAuth 2.0 authorization server: token endpoint plus the
// discovery documents that let clients and resource servers verify tokens.
type Server struct {
	cfg *config.Config
	key ed25519.PrivateKey
	pub ed25519.PublicKey
	kid string
	Now func() time.Time
	// OnEvent, when set, is called once per token request.
	OnEvent func(Event)
}

// NewServer builds a Server that signs with key and authenticates the clients
// in cfg.
func NewServer(cfg *config.Config, key ed25519.PrivateKey) *Server {
	pub := key.Public().(ed25519.PublicKey)
	return &Server{cfg: cfg, key: key, pub: pub, kid: KeyID(pub), Now: time.Now}
}

// Verifier returns a Verifier for tokens this server issues.
func (s *Server) Verifier() *Verifier {
	return &Verifier{
		Keys:     map[string]ed25519.PublicKey{s.kid: s.pub},
		Issuer:   s.cfg.Issuer,
		Audience: s.cfg.Audience,
		Now:      func() time.Time { return s.Now() },
	}
}

func (s *Server) emit(e Event) {
	if s.OnEvent != nil {
		s.OnEvent(e)
	}
}

func newJTI() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// secretMatches compares a presented secret with the configured hash in
// constant time. An unknown client is compared against a zero hash so the
// response time does not reveal whether the client_id exists.
func secretMatches(known bool, wantHex, secret string) bool {
	want := make([]byte, sha256.Size)
	if known {
		if b, err := hex.DecodeString(wantHex); err == nil && len(b) == sha256.Size {
			want = b
		}
	}
	got := sha256.Sum256([]byte(secret))
	match := subtle.ConstantTimeCompare(got[:], want) == 1
	return match && known
}

func jsonEncode(w http.ResponseWriter, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
