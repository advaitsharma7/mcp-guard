package detect

import "testing"

func TestNewRejectsUnknownNames(t *testing.T) {
	if _, err := New(Options{Enable: []string{"nope"}}); err == nil {
		t.Error("expected error for unknown enable name")
	}
	if _, err := New(Options{Disable: []string{"nope"}}); err == nil {
		t.Error("expected error for unknown disable name")
	}
}

func TestDisableTurnsDetectorOff(t *testing.T) {
	r, err := New(Options{Disable: []string{"private_key"}})
	if err != nil {
		t.Fatal(err)
	}
	in := "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
	if got, f := r.String(in); got != in || f.Total() != 0 {
		t.Errorf("disabled detector still fired: %q %v", got, f)
	}
}
