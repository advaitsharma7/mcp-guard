package scope

import "testing"

func mustSet(t *testing.T, scopes ...string) *Set {
	t.Helper()
	s, err := NewSet(scopes)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAllows(t *testing.T) {
	tests := []struct {
		name           string
		scopes         []string
		upstream, tool string
		want           bool
	}{
		{"exact allow", []string{"tools:github/create_issue"}, "github", "create_issue", true},
		{"exact allow other tool", []string{"tools:github/create_issue"}, "github", "delete_repo", false},
		{"wildcard allow", []string{"tools:github/*"}, "github", "anything", true},
		{"wildcard wrong upstream", []string{"tools:github/*"}, "jira", "anything", false},
		{"no scopes", nil, "github", "x", false},
		{"deny beats wildcard allow", []string{"tools:github/*", "deny:github/delete_repo"}, "github", "delete_repo", false},
		{"deny leaves other tools", []string{"tools:github/*", "deny:github/delete_repo"}, "github", "create_issue", true},
		{"deny glob", []string{"tools:github/*", "deny:github/delete_*"}, "github", "delete_branch", false},
		{"deny order does not matter", []string{"deny:github/delete_repo", "tools:github/*"}, "github", "delete_repo", false},
		{"deny beats exact allow", []string{"tools:github/delete_repo", "deny:github/delete_repo"}, "github", "delete_repo", false},
		{"deny alone allows nothing", []string{"deny:github/x"}, "github", "y", false},
		{"deny on all upstreams", []string{"tools:*/*", "deny:*/delete_*"}, "jira", "delete_issue", false},
		{"allow on all upstreams", []string{"tools:*/search"}, "jira", "search", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := mustSet(t, tc.scopes...).Allows(tc.upstream, tc.tool); got != tc.want {
				t.Errorf("Allows(%q,%q) = %v, want %v", tc.upstream, tc.tool, got, tc.want)
			}
		})
	}
}

func TestNewSetRejectsBadScope(t *testing.T) {
	if _, err := NewSet([]string{"tools:github/*", "bogus"}); err == nil {
		t.Error("expected an error for a malformed scope")
	}
}

func TestCoversUpstream(t *testing.T) {
	s := mustSet(t, "tools:github/create_issue", "deny:jira/*")
	if !s.CoversUpstream("github") {
		t.Error("github should be covered")
	}
	if s.CoversUpstream("jira") {
		t.Error("a deny rule alone must not cover an upstream")
	}
	if s.CoversUpstream("slack") {
		t.Error("slack should not be covered")
	}
}
