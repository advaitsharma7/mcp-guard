package config

import "strings"

// DefaultAllowedMethods is what a client may send when it sets no
// allowed_methods. Resources and prompts are left out on purpose: they are not
// covered by tool scopes, so a deployment has to opt in per client.
var DefaultAllowedMethods = []string{
	"initialize",
	"ping",
	"notifications/initialized",
	"notifications/cancelled",
	"notifications/progress",
	"tools/list",
	"tools/call",
}

// AllowsMethod reports whether the client may send the JSON-RPC method.
// Patterns match exactly, or by prefix when they end in "*".
func (c Client) AllowsMethod(method string) bool {
	patterns := c.AllowedMethods
	if len(patterns) == 0 {
		patterns = DefaultAllowedMethods
	}
	for _, p := range patterns {
		if prefix, wild := strings.CutSuffix(p, "*"); wild {
			if strings.HasPrefix(method, prefix) {
				return true
			}
		} else if p == method {
			return true
		}
	}
	return false
}

// Client returns the configured client with the given id.
func (c *Config) Client(id string) (Client, bool) {
	for _, cl := range c.Clients {
		if cl.ID == id {
			return cl, true
		}
	}
	return Client{}, false
}
