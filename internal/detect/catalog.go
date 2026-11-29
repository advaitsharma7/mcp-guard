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
			Hint:      hasAny("PRIVATE KEY"),
		},
		{
			Name:      "jwt",
			Pattern:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`),
			DefaultOn: true,
			Hint:      hasAny("eyJ"),
		},
		{
			Name:      "github_token",
			Pattern:   regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})`),
			DefaultOn: true,
			Hint:      all(hasAny("gh", "github_pat_"), hasAny("_")),
		},
		{
			Name:      "slack_token",
			Pattern:   regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`),
			DefaultOn: true,
			Hint:      hasAny("xox"),
		},
		{
			Name:      "aws_access_key_id",
			Pattern:   regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b`),
			DefaultOn: true,
			Hint:      hasAny("AKIA", "ASIA", "AGPA", "AIDA", "AROA"),
		},
		{
			Name:       "aws_secret_key",
			Pattern:    regexp.MustCompile(`(?i)aws_?secret(?:_?access)?(?:_?key)?["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})`),
			ValueGroup: 1,
			DefaultOn:  true,
			Hint:       hasAnyFold("aws"),
		},
		{
			Name:       "generic_secret",
			Pattern:    regexp.MustCompile(`(?i)(?:api[_-]?key|secret|password|passwd|token)["']?\s*[:=]\s*["']?([^\s"',;&]{6,})`),
			ValueGroup: 1,
			Validate:   plausibleSecret,
			DefaultOn:  true,
			Hint:       hasAnyFold("key", "secret", "password", "passwd", "token"),
		},
		{
			Name:      "email",
			Pattern:   regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`),
			DefaultOn: true,
			Hint:      hasAny("@"),
		},
		{
			Name:      "credit_card",
			Pattern:   regexp.MustCompile(`\b(?:\d{4}[ -]){3}\d{1,7}\b|\b\d{4}[ -]\d{6}[ -]\d{5}\b|\b\d{13,19}\b`),
			Validate:  plausibleCard,
			DefaultOn: true,
			Hint:      atLeastDigits(13),
		},
		{
			Name:      "us_ssn",
			Pattern:   regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
			Validate:  plausibleSSN,
			DefaultOn: true,
			Hint:      all(atLeastDigits(9), hasAny("-")),
		},
		{
			Name:      "us_phone",
			Pattern:   regexp.MustCompile(`(?:\+?1[ .-]?)?(?:\(\d{3}\)[ .-]?|\b\d{3}[ .-])\d{3}[ .-]\d{4}\b`),
			Validate:  plausiblePhone,
			DefaultOn: true,
			Hint:      atLeastDigits(10),
		},
		{
			Name:    "ipv4",
			Pattern: regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`),
			Hint:    all(atLeastDigits(4), hasAny(".")),
		},
	}
}
