package demo

// toolDefinitions lists the demo tools as tools/list returns them.
func toolDefinitions() []map[string]any {
	object := func(required string, props map[string]any) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": []string{required}}
	}
	str := map[string]any{"type": "string"}
	return []map[string]any{
		{"name": "search_docs", "description": "Search the documentation wiki.",
			"inputSchema": object("query", map[string]any{"query": str})},
		{"name": "read_ticket", "description": "Read a support ticket by id.",
			"inputSchema": object("id", map[string]any{"id": str})},
		{"name": "send_email", "description": "Send an email.",
			"inputSchema": object("to", map[string]any{"to": str, "subject": str, "body": str})},
		{"name": "delete_repo", "description": "Delete a repository. Destructive.",
			"inputSchema": object("name", map[string]any{"name": str})},
	}
}
