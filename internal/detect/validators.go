package detect

import "strings"

// plausibleSecret rejects values that are clearly not secrets: an existing
// placeholder, masking characters, or common "no value" words.
func plausibleSecret(v string) bool {
	if strings.HasPrefix(v, placeholderPrefix) {
		return false
	}
	switch strings.ToLower(v) {
	case "undefined", "redacted", "password", "required", "optional":
		return false
	}
	return strings.Trim(v, v[:1]) != ""
}
