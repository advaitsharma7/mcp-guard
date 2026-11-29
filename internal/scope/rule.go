package scope

import (
	"fmt"
	"path"
	"strings"
)

// Rule is one parsed scope.
type Rule struct {
	Deny     bool
	Upstream string // path.Match pattern
	Tool     string // path.Match pattern
}

// Parse parses a single scope string such as "tools:github/create_issue".
func Parse(s string) (Rule, error) {
	var r Rule
	var rest string
	switch {
	case strings.HasPrefix(s, "tools:"):
		rest = strings.TrimPrefix(s, "tools:")
	case strings.HasPrefix(s, "deny:"):
		r.Deny = true
		rest = strings.TrimPrefix(s, "deny:")
	default:
		return Rule{}, fmt.Errorf("scope %q: must start with \"tools:\" or \"deny:\"", s)
	}
	upstream, tool, ok := strings.Cut(rest, "/")
	if !ok || upstream == "" || tool == "" {
		return Rule{}, fmt.Errorf("scope %q: expected <prefix>:<upstream>/<tool>", s)
	}
	for _, pattern := range []string{upstream, tool} {
		if _, err := path.Match(pattern, ""); err != nil {
			return Rule{}, fmt.Errorf("scope %q: bad pattern %q: %w", s, pattern, err)
		}
	}
	r.Upstream, r.Tool = upstream, tool
	return r, nil
}

// matches reports whether the rule's patterns match the upstream and tool.
func (r Rule) matches(upstream, tool string) bool {
	okUp, _ := path.Match(r.Upstream, upstream)
	okTool, _ := path.Match(r.Tool, tool)
	return okUp && okTool
}
