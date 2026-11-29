package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const maxTokenTTLSeconds = 3600

// validate checks the whole config and reports every problem found.
func (c *Config) validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	c.validateServer(add)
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
