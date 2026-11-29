package scope

import "testing"

// FuzzParse checks that Parse never panics, and that a rule it accepts can be
// matched against arbitrary names without panicking.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{"tools:github/*", "deny:a/b", "tools:[/x", "tools:a/\\", "", "tools:/"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		r, err := Parse(in)
		if err != nil {
			return
		}
		r.matches("github", "create_issue")
		r.matches("", "")
	})
}
