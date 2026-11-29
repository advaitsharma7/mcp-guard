package detect_test

import (
	"fmt"
	"sort"

	"github.com/advaitsharma7/mcp-guard/internal/detect"
)

func ExampleRedactor_String() {
	r, _ := detect.New(detect.Options{})
	out, findings := r.String("Contact jane@example.com, card 4111 1111 1111 1111")
	fmt.Println(out)

	var names []string
	for name := range findings {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("%s=%d\n", name, findings[name])
	}
	// Output:
	// Contact [REDACTED:email], card [REDACTED:credit_card]
	// credit_card=1
	// email=1
}

func ExampleRedactor_Value() {
	r, _ := detect.New(detect.Options{})
	out, _ := r.Value(map[string]any{"text": "ssn 123-45-6789", "password": "hunter2"})
	fmt.Println(out)
	// Output:
	// map[password:[REDACTED:generic_secret] text:ssn [REDACTED:us_ssn]]
}
