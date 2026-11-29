package scope

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		in      string
		want    Rule
		wantErr bool
	}{
		{"tools:github/*", Rule{Upstream: "github", Tool: "*"}, false},
		{"tools:github/create_issue", Rule{Upstream: "github", Tool: "create_issue"}, false},
		{"deny:github/delete_*", Rule{Deny: true, Upstream: "github", Tool: "delete_*"}, false},
		{"tools:*/search_?", Rule{Upstream: "*", Tool: "search_?"}, false},
		{"tools:github/[ab]*", Rule{Upstream: "github", Tool: "[ab]*"}, false},
		{"github/*", Rule{}, true},
		{"tools:github", Rule{}, true},
		{"tools:/x", Rule{}, true},
		{"tools:github/", Rule{}, true},
		{"read:github/x", Rule{}, true},
		{"tools:github/[", Rule{}, true},
		{"", Rule{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got, err := Parse(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestRuleMatches(t *testing.T) {
	r, _ := Parse("tools:git*/create_*")
	tests := []struct {
		upstream, tool string
		want           bool
	}{
		{"github", "create_issue", true},
		{"gitlab", "create_mr", true},
		{"github", "delete_repo", false},
		{"jira", "create_issue", false},
	}
	for _, tc := range tests {
		if got := r.matches(tc.upstream, tc.tool); got != tc.want {
			t.Errorf("matches(%q,%q) = %v", tc.upstream, tc.tool, got)
		}
	}
}
