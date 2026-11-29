package detect

import (
	"fmt"
	"slices"
)

// genericName is the detector that also governs key-name based redaction.
const genericName = "generic_secret"

// Options selects detectors on top of each detector's default.
type Options struct {
	// Enable turns on detectors that are off by default (such as "ipv4").
	Enable []string
	// Disable turns off detectors, taking precedence over Enable.
	Disable []string
}

// Redactor applies the enabled detectors in catalog order.
type Redactor struct {
	active []Detector
	// keyed is true when generic_secret is on, which also enables
	// key-name based redaction of JSON values.
	keyed bool
}

// Names lists every known detector name in catalog order.
func Names() []string {
	var names []string
	for _, d := range catalog() {
		names = append(names, d.Name)
	}
	return names
}

// New builds a Redactor. Unknown detector names are an error so a typo in the
// config cannot silently leave a detector off.
func New(opts Options) (*Redactor, error) {
	all := catalog()
	known := Names()
	for _, name := range slices.Concat(opts.Enable, opts.Disable) {
		if !slices.Contains(known, name) {
			return nil, fmt.Errorf("unknown detector %q (known: %v)", name, known)
		}
	}
	r := &Redactor{}
	for _, d := range all {
		on := d.DefaultOn || slices.Contains(opts.Enable, d.Name)
		if slices.Contains(opts.Disable, d.Name) {
			on = false
		}
		if on {
			r.active = append(r.active, d)
			r.keyed = r.keyed || d.Name == genericName
		}
	}
	return r, nil
}

// String redacts s and reports what was found.
func (r *Redactor) String(s string) (string, Findings) {
	findings := Findings{}
	for i := range r.active {
		var n int
		s, n = r.active[i].apply(s)
		if n > 0 {
			findings[r.active[i].Name] += n
		}
	}
	return s, findings
}
