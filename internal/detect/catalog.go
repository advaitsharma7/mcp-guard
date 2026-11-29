package detect

import "regexp"

// catalog lists every detector. Order matters: specific token formats run
// before generic key=value matching so the specific name wins.
func catalog() []Detector {
	return []Detector{
		{
			Name:      "private_key",
			Pattern:   regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`),
			DefaultOn: true,
		},
	}
}
