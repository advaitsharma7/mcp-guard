package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// Default values applied when a field is omitted.
const (
	DefaultListen                 = "127.0.0.1:8080"
	DefaultAudience               = "mcp-guard"
	DefaultTokenTTLSeconds        = 300
	DefaultMaxBodyBytes           = 4 << 20
	DefaultUpstreamTimeoutSeconds = 30
	DefaultInjectionMode          = "flag"
	DefaultInjectionThreshold     = 5
)

// Config is the whole configuration file.
type Config struct {
	// Listen is the address the gateway binds to.
	Listen string `json:"listen"`
	// Issuer is the public base URL of the gateway; it becomes the "iss"
	// claim and the base of the OAuth metadata endpoints.
	Issuer string `json:"issuer"`
	// Audience is the "aud" claim tokens must carry.
	Audience string `json:"audience"`
	// SigningKeyPath points at the PEM Ed25519 key made by mcp-guard-keygen.
	SigningKeyPath string `json:"signing_key_path"`
	// TokenTTLSeconds is the lifetime of issued access tokens.
	TokenTTLSeconds int `json:"token_ttl_seconds"`
	// MaxBodyBytes caps request bodies, upstream JSON responses and single
	// SSE events.
	MaxBodyBytes int64 `json:"max_body_bytes"`
	// UpstreamTimeoutSeconds bounds the wait for upstream response headers.
	UpstreamTimeoutSeconds int `json:"upstream_timeout_seconds"`

	Upstreams map[string]Upstream `json:"upstreams"`
	Clients   []Client            `json:"clients"`
	Detectors Detectors           `json:"detectors"`
	Injection Injection           `json:"injection"`
	RateLimit RateLimit           `json:"rate_limit"`
	Audit     Audit               `json:"audit"`
}

// Upstream is one MCP server the gateway fronts at /mcp/<name>.
type Upstream struct {
	// URL is the upstream's Streamable HTTP endpoint.
	URL string `json:"url"`
	// BearerToken is a static credential sent to the upstream. Prefer
	// BearerTokenEnv so the secret stays out of the file.
	BearerToken string `json:"bearer_token"`
	// BearerTokenEnv names an environment variable holding that credential.
	BearerTokenEnv string `json:"bearer_token_env"`

	bearer string
}

// Bearer returns the upstream credential, or "" if there is none. After
// validation it includes a value read from BearerTokenEnv; a Config built in
// code without validation falls back to BearerToken.
func (u Upstream) Bearer() string {
	if u.bearer != "" {
		return u.bearer
	}
	return u.BearerToken
}

// Client is an agent allowed to request tokens.
type Client struct {
	ID string `json:"client_id"`
	// SecretSHA256 is the hex SHA-256 of the client secret. Client secrets
	// are random and high entropy, so a fast hash is adequate here.
	SecretSHA256 string `json:"client_secret_sha256"`
	// Scopes are the scopes the client may request (see package scope).
	Scopes []string `json:"scopes"`
	// AllowedMethods lists JSON-RPC methods the client may send. Entries may
	// end in "*" as a prefix wildcard. Empty means DefaultAllowedMethods.
	AllowedMethods []string `json:"allowed_methods"`
}

// Detectors tunes redaction.
type Detectors struct {
	Enable  []string `json:"enable"`
	Disable []string `json:"disable"`
}

// Injection tunes prompt-injection handling of tool results.
type Injection struct {
	// Mode is "flag" or "block".
	Mode string `json:"mode"`
	// Threshold is the score at which a result counts as suspicious.
	Threshold int `json:"threshold"`
}

// RateLimit is a per-client token bucket on tools/call. Zero values disable it.
type RateLimit struct {
	RequestsPerSecond float64 `json:"requests_per_second"`
	Burst             int     `json:"burst"`
}

// Audit configures the audit log.
type Audit struct {
	// Path is the JSON Lines file, or "-" for standard output.
	Path string `json:"path"`
	// Fsync forces each record to disk, trading speed for durability.
	Fsync bool `json:"fsync"`
}

// TokenTTL returns the access token lifetime.
func (c *Config) TokenTTL() time.Duration {
	return time.Duration(c.TokenTTLSeconds) * time.Second
}

// UpstreamTimeout returns the response-header timeout for upstream calls.
func (c *Config) UpstreamTimeout() time.Duration {
	return time.Duration(c.UpstreamTimeoutSeconds) * time.Second
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.Audience == "" {
		c.Audience = DefaultAudience
	}
	if c.TokenTTLSeconds == 0 {
		c.TokenTTLSeconds = DefaultTokenTTLSeconds
	}
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if c.UpstreamTimeoutSeconds == 0 {
		c.UpstreamTimeoutSeconds = DefaultUpstreamTimeoutSeconds
	}
	if c.Injection.Mode == "" {
		c.Injection.Mode = DefaultInjectionMode
	}
	if c.Injection.Threshold == 0 {
		c.Injection.Threshold = DefaultInjectionThreshold
	}
}

// decode reads a config from r and applies defaults without validating it.
func decode(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("decode config: unexpected data after the JSON object")
	}
	cfg.applyDefaults()
	return &cfg, nil
}

// Parse decodes a config from r, applies defaults and validates it. Unknown
// fields and trailing data are errors, as is anything validate rejects.
func Parse(r io.Reader) (*Config, error) {
	cfg, err := decode(r)
	if err != nil {
		return nil, err
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return cfg, nil
}

// Load reads and parses the config file at path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	cfg, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}
