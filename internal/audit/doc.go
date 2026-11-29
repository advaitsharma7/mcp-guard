// Package audit writes one JSON line per gateway decision. Records carry
// metadata only: counts of redactions, signal names and a SHA-256 of the call
// arguments, never the arguments, results or any matched secret.
package audit
