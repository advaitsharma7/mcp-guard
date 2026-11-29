package detect

import (
	"regexp"
	"strings"
	"testing"
)

func TestApplyWholeMatch(t *testing.T) {
	d := Detector{Name: "digits", Pattern: regexp.MustCompile(`\d+`)}
	got, n := d.apply("a 12 b 345")
	if got != "a [REDACTED:digits] b [REDACTED:digits]" || n != 2 {
		t.Errorf("got %q, %d", got, n)
	}
}

func TestApplyValueGroupKeepsKey(t *testing.T) {
	d := Detector{Name: "pw", Pattern: regexp.MustCompile(`(password=)(\S+)`), ValueGroup: 2}
	got, _ := d.apply("password=hunter2 ok")
	if got != "password=[REDACTED:pw] ok" {
		t.Errorf("got %q", got)
	}
}

func TestApplyValidatorRejectsMatch(t *testing.T) {
	d := Detector{
		Name:     "even",
		Pattern:  regexp.MustCompile(`\d+`),
		Validate: func(s string) bool { return strings.HasSuffix(s, "2") },
	}
	got, n := d.apply("12 13")
	if got != "[REDACTED:even] 13" || n != 1 {
		t.Errorf("got %q, %d", got, n)
	}
}

func TestApplyNoMatchReturnsInput(t *testing.T) {
	d := Detector{Name: "x", Pattern: regexp.MustCompile(`zzz`)}
	if got, n := d.apply("abc"); got != "abc" || n != 0 {
		t.Errorf("got %q, %d", got, n)
	}
}

func TestFindings(t *testing.T) {
	f := Findings{"a": 1}
	f.Merge(Findings{"a": 2, "b": 1})
	if f["a"] != 3 || f["b"] != 1 || f.Total() != 4 {
		t.Errorf("got %v", f)
	}
}
