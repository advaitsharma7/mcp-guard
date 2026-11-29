// Package scope implements the OAuth scope grammar mcp-guard uses to decide
// which tools a client may see and call.
//
// Two scope forms exist:
//
//	tools:<upstream>/<tool-glob>   allow matching tools
//	deny:<upstream>/<tool-glob>    deny matching tools; deny always wins
//
// Both parts are path.Match patterns, so "tools:github/*" allows every tool of
// the github upstream and "deny:github/delete_*" removes the destructive ones.
package scope
