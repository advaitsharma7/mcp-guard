package scope

import (
	"fmt"
	"path"
)

// Set is the compiled scopes of one client or token.
type Set struct {
	allow []Rule
	deny  []Rule
}

// NewSet parses scopes into a Set. Any malformed scope is an error: a policy
// that silently ignores a typo could grant or withhold the wrong access.
func NewSet(scopes []string) (*Set, error) {
	s := &Set{}
	for _, raw := range scopes {
		r, err := Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("parse scope: %w", err)
		}
		if r.Deny {
			s.deny = append(s.deny, r)
		} else {
			s.allow = append(s.allow, r)
		}
	}
	return s, nil
}

// Allows reports whether the set permits calling tool on upstream. A matching
// deny rule always wins over any allow rule; no matching allow rule means no.
func (s *Set) Allows(upstream, tool string) bool {
	for _, r := range s.deny {
		if r.matches(upstream, tool) {
			return false
		}
	}
	for _, r := range s.allow {
		if r.matches(upstream, tool) {
			return true
		}
	}
	return false
}

// CoversUpstream reports whether any allow rule could apply to the upstream,
// so a client with no access to it can be turned away before any forwarding.
func (s *Set) CoversUpstream(upstream string) bool {
	for _, r := range s.allow {
		if ok, _ := path.Match(r.Upstream, upstream); ok {
			return true
		}
	}
	return false
}
