// Package detect finds and redacts secrets and personal data in text and in
// arbitrary decoded JSON. Detectors return counts per detector name; matched
// values are never returned, so findings are safe to log.
package detect
