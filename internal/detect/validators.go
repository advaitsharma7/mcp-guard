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

// onlyDigits drops separators from a candidate number.
func onlyDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// plausibleCard accepts 13-19 digit numbers that start with a major issuer
// digit and pass the Luhn checksum.
func plausibleCard(v string) bool {
	d := onlyDigits(v)
	if len(d) < 13 || len(d) > 19 || d[0] < '3' || d[0] > '6' {
		return false
	}
	return luhn(d)
}

// plausibleSSN rejects number ranges the SSA never issues.
func plausibleSSN(v string) bool {
	d := onlyDigits(v)
	if len(d) != 9 {
		return false
	}
	area, group, serial := d[:3], d[3:5], d[5:]
	return area != "000" && area != "666" && area[0] != '9' && group != "00" && serial != "0000"
}

// plausiblePhone requires a valid NANP shape: optional leading 1, then an
// area code and exchange that do not start with 0 or 1.
func plausiblePhone(v string) bool {
	d := onlyDigits(v)
	if len(d) == 11 && d[0] == '1' {
		d = d[1:]
	}
	return len(d) == 10 && d[0] >= '2' && d[3] >= '2'
}
