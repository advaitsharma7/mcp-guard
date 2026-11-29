package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/advaitsharma7/mcp-guard/internal/detect"
	"github.com/advaitsharma7/mcp-guard/internal/scope"
)

// upstreamName is what may appear in /mcp/<name> and in scopes.
var upstreamName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

const maxTokenTTLSeconds = 3600

// validate checks the whole config and reports every problem found.
func (c *Config) validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	c.validateServer(add)
	c.validateUpstreams(add)
	c.validateClients(add)
	c.validatePolicies(add)
	return errors.Join(errs...)
}

func (c *Config) validateServer(add func(string, ...any)) {
	if u, err := url.Parse(c.Issuer); err != nil || c.Issuer == "" ||
		(u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		add("issuer: must be an absolute http(s) URL, got %q", c.Issuer)
	} else {
		c.Issuer = strings.TrimRight(c.Issuer, "/")
	}
	if c.SigningKeyPath == "" {
		add("signing_key_path: required (create one with mcp-guard-keygen)")
	}
	if c.TokenTTLSeconds < 1 || c.TokenTTLSeconds > maxTokenTTLSeconds {
		add("token_ttl_seconds: must be between 1 and %d, got %d", maxTokenTTLSeconds, c.TokenTTLSeconds)
	}
	if c.MaxBodyBytes < 1 {
		add("max_body_bytes: must be positive, got %d", c.MaxBodyBytes)
	}
	if c.UpstreamTimeoutSeconds < 1 {
		add("upstream_timeout_seconds: must be positive, got %d", c.UpstreamTimeoutSeconds)
	}
}

func (c *Config) validateUpstreams(add func(string, ...any)) {
	if len(c.Upstreams) == 0 {
		add("upstreams: at least one upstream is required")
	}
	names := make([]string, 0, len(c.Upstreams))
	for name := range c.Upstreams {
		names = append(names, name)
	}
	slices.Sort(names) // stable error order
	for _, name := range names {
		u := c.Upstreams[name]
		if !upstreamName.MatchString(name) {
			add("upstreams.%s: name must match %s", name, upstreamName)
		}
		if pu, err := url.Parse(u.URL); err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			add("upstreams.%s.url: must be an absolute http(s) URL, got %q", name, u.URL)
		}
		if u.BearerToken != "" && u.BearerTokenEnv != "" {
			add("upstreams.%s: set bearer_token or bearer_token_env, not both", name)
		}
		u.bearer = u.BearerToken
		if u.BearerTokenEnv != "" {
			u.bearer = os.Getenv(u.BearerTokenEnv)
			if u.bearer == "" {
				add("upstreams.%s.bearer_token_env: environment variable %s is not set", name, u.BearerTokenEnv)
			}
		}
		c.Upstreams[name] = u
	}
}

func (c *Config) validateClients(add func(string, ...any)) {
	if len(c.Clients) == 0 {
		add("clients: at least one client is required")
	}
	seen := map[string]bool{}
	for i, cl := range c.Clients {
		where := fmt.Sprintf("clients[%d]", i)
		if cl.ID == "" {
			add("%s.client_id: required", where)
		} else {
			where = fmt.Sprintf("clients[%s]", cl.ID)
			if seen[cl.ID] {
				add("%s: duplicate client_id", where)
			}
			seen[cl.ID] = true
		}
		if b, err := hex.DecodeString(cl.SecretSHA256); err != nil || len(b) != 32 {
			add("%s.client_secret_sha256: must be 64 hex characters (SHA-256 of the secret)", where)
		}
		if len(cl.Scopes) == 0 {
			add("%s.scopes: at least one scope is required", where)
		}
		if _, err := scope.NewSet(cl.Scopes); err != nil {
			add("%s.scopes: %v", where, err)
		}
		for _, m := range cl.AllowedMethods {
			if strings.TrimSpace(m) == "" || m == "*" {
				add("%s.allowed_methods: %q is not a useful method pattern", where, m)
			}
		}
	}
}

func (c *Config) validatePolicies(add func(string, ...any)) {
	if _, err := detect.New(detect.Options{Enable: c.Detectors.Enable, Disable: c.Detectors.Disable}); err != nil {
		add("detectors: %v", err)
	}
	if c.Injection.Mode != "flag" && c.Injection.Mode != "block" {
		add("injection.mode: must be \"flag\" or \"block\", got %q", c.Injection.Mode)
	}
	if c.Injection.Threshold < 1 {
		add("injection.threshold: must be at least 1, got %d", c.Injection.Threshold)
	}
	rl := c.RateLimit
	switch {
	case rl.RequestsPerSecond < 0 || rl.Burst < 0:
		add("rate_limit: values must not be negative")
	case (rl.RequestsPerSecond > 0) != (rl.Burst > 0):
		add("rate_limit: requests_per_second and burst must be set together (or both left at 0 to disable)")
	}
	if c.Audit.Path == "" {
		add("audit.path: required (a file path, or \"-\" for standard output)")
	}
}
