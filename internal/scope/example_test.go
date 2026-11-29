package scope_test

import (
	"fmt"

	"github.com/advaitsharma7/mcp-guard/internal/scope"
)

func ExampleSet_Allows() {
	set, _ := scope.NewSet([]string{"tools:github/*", "deny:github/delete_*"})
	fmt.Println(set.Allows("github", "create_issue"))
	fmt.Println(set.Allows("github", "delete_repo"))
	fmt.Println(set.Allows("jira", "create_issue"))
	// Output:
	// true
	// false
	// false
}
