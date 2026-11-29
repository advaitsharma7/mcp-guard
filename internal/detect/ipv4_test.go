package detect

import "testing"

func TestIPv4OffByDefault(t *testing.T) {
	r, _ := New(Options{})
	if got, _ := r.String("host 10.0.0.12"); got != "host 10.0.0.12" {
		t.Errorf("ipv4 fired while disabled: %q", got)
	}
}

func TestIPv4WhenEnabled(t *testing.T) {
	r, err := New(Options{Enable: []string{"ipv4"}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, in, want string
	}{
		{"private", "host 10.0.0.12 up", "host [REDACTED:ipv4] up"},
		{"public", "203.0.113.7", "[REDACTED:ipv4]"},
		{"octet over 255 untouched", "300.1.1.1", "300.1.1.1"},
		{"three octets untouched", "10.0.0", "10.0.0"},
		{"version string untouched", "v1.2.3", "v1.2.3"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
