// Package config loads and validates the mcp-guard JSON configuration file.
//
// The file is decoded strictly (unknown fields are an error), defaults are
// applied, and every problem found is reported together so a config can be
// fixed in one pass.
package config
