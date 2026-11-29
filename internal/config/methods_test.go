package config

import "testing"

func TestAllowsMethodDefaults(t *testing.T) {
	c := Client{}
	for _, m := range []string{"initialize", "ping", "tools/list", "tools/call", "notifications/initialized"} {
		if !c.AllowsMethod(m) {
			t.Errorf("%s should be allowed by default", m)
		}
	}
	for _, m := range []string{"resources/read", "prompts/get", "sampling/createMessage", "tools/call/extra", ""} {
		if c.AllowsMethod(m) {
			t.Errorf("%s should be denied by default", m)
		}
	}
}

func TestAllowsMethodCustomList(t *testing.T) {
	c := Client{AllowedMethods: []string{"tools/list", "resources/*"}}
	tests := map[string]bool{
		"tools/list":          true,
		"tools/call":          false,
		"resources/read":      true,
		"resources/templates": true,
		"resource":            false,
		"initialize":          false,
	}
	for method, want := range tests {
		if got := c.AllowsMethod(method); got != want {
			t.Errorf("AllowsMethod(%q) = %v, want %v", method, got, want)
		}
	}
}

func TestConfigClientLookup(t *testing.T) {
	cfg := &Config{Clients: []Client{{ID: "a"}, {ID: "b", Scopes: []string{"x"}}}}
	if c, ok := cfg.Client("b"); !ok || len(c.Scopes) != 1 {
		t.Errorf("lookup b = %+v, %v", c, ok)
	}
	if _, ok := cfg.Client("zzz"); ok {
		t.Error("unknown client found")
	}
}
