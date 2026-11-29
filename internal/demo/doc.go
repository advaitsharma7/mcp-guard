// Package demo implements a deliberately small MCP server over the Streamable
// HTTP transport. It exists to exercise mcp-guard: its tools return text that
// contains an email address, a fake AWS key and a prompt-injection attempt.
// Nothing here touches the network, filesystem or any real service.
package demo
