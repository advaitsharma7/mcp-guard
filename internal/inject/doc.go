// Package inject scores text returned by MCP tools for signs of prompt
// injection and removes invisible characters that can smuggle instructions
// past a human reader.
//
// The scoring is a transparent heuristic: each signal has a fixed weight and
// the score is the sum over distinct signals found. It will miss paraphrased
// or non-English attacks and will occasionally flag benign text that quotes
// attack phrases, so treat a flag as a reason for caution, not proof.
package inject
