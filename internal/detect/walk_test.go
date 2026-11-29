package detect

import (
	"encoding/json"
	"reflect"
	"testing"
)

func decode(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestValueWalksNestedStructures(t *testing.T) {
	r, _ := New(Options{})
	in := decode(t, `{
		"content": [
			{"type": "text", "text": "mail jane@example.com"},
			{"type": "text", "text": "key AKIAIOSFODNN7EXAMPLE"}
		],
		"meta": {"owner": {"contact": ["a@b.io", 7, true, null]}},
		"count": 2
	}`)
	want := decode(t, `{
		"content": [
			{"type": "text", "text": "mail [REDACTED:email]"},
			{"type": "text", "text": "key [REDACTED:aws_access_key_id]"}
		],
		"meta": {"owner": {"contact": ["[REDACTED:email]", 7, true, null]}},
		"count": 2
	}`)
	got, f := r.Value(in)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if f["email"] != 2 || f["aws_access_key_id"] != 1 || f.Total() != 3 {
		t.Errorf("findings = %v", f)
	}
}

func TestValueDoesNotMutateInput(t *testing.T) {
	r, _ := New(Options{})
	in := decode(t, `{"a":["x@y.io"]}`)
	r.Value(in)
	if !reflect.DeepEqual(in, decode(t, `{"a":["x@y.io"]}`)) {
		t.Errorf("input was mutated: %v", in)
	}
}

func TestValueScalarsAndEmpty(t *testing.T) {
	r, _ := New(Options{})
	for _, in := range []any{nil, 3.5, true, []any{}, map[string]any{}} {
		got, f := r.Value(in)
		if !reflect.DeepEqual(got, in) || f.Total() != 0 {
			t.Errorf("Value(%v) = %v, %v", in, got, f)
		}
	}
}

func TestValueTopLevelString(t *testing.T) {
	r, _ := New(Options{})
	got, _ := r.Value("call 415-555-0132")
	if got != "call [REDACTED:us_phone]" {
		t.Errorf("got %v", got)
	}
}

func TestValueRedactsByKeyName(t *testing.T) {
	r, _ := New(Options{})
	in := decode(t, `{"user":"bob","password":"abc","nested":{"api_key":"k","token":"","note":"hi"}}`)
	want := decode(t, `{"user":"bob","password":"[REDACTED:generic_secret]","nested":{"api_key":"[REDACTED:generic_secret]","token":"","note":"hi"}}`)
	got, f := r.Value(in)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if f["generic_secret"] != 2 {
		t.Errorf("findings = %v", f)
	}
}

func TestValueKeyNameRedactionFollowsGenericSetting(t *testing.T) {
	r, _ := New(Options{Disable: []string{"generic_secret"}})
	in := decode(t, `{"password":"abc"}`)
	if got, _ := r.Value(in); !reflect.DeepEqual(got, in) {
		t.Errorf("redacted with generic_secret disabled: %v", got)
	}
}

func TestValueKeyNameIgnoresNonStringsAndSimilarKeys(t *testing.T) {
	r, _ := New(Options{})
	in := decode(t, `{"max_tokens":512,"token":{"id":1},"passwords_policy":"strict"}`)
	if got, _ := r.Value(in); !reflect.DeepEqual(got, in) {
		t.Errorf("unexpected change: %v", got)
	}
}
