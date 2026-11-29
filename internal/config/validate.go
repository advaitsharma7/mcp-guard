package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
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
