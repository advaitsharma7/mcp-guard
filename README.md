# mcp-guard

A reverse proxy that sits between AI agents and [MCP](https://modelcontextprotocol.io) servers over the Streamable HTTP transport. It authenticates each agent with a short-lived OAuth 2.0 access token, lets it see and call only the tools its scopes allow, redacts secrets and personal data crossing the boundary in both directions, flags likely prompt injection in tool results, and writes an audit log of every call.

Go standard library only: no third-party modules.

## Why

An MCP server usually trusts whoever can reach it, and an agent usually trusts whatever a tool returns. Both are risky once agents hold real credentials and read untrusted text (tickets, web pages, wiki notes). mcp-guard puts one enforcement point in the middle, so a deployment can answer: which agent called which tool, with what scope, and what sensitive data went past.

## Architecture

```mermaid
flowchart LR
    Agent[Agent / MCP client] -- "POST /mcp/&lt;upstream&gt;<br/>Bearer JWT" --> Guard

    subgraph Guard[mcp-guard]
        direction TB
        Auth[verify token<br/>EdDSA, aud, iss, exp] --> Policy[method allowlist<br/>tool scopes<br/>rate limit]
        Policy --> ReqRedact[redact arguments]
        ReqRedact --> Fwd[forward]
        Resp[match response to request id] --> ListF[filter tools/list]
        Resp --> Inj[strip hidden chars<br/>score injection]
        Inj --> ResRedact[redact result]
        Fwd -.-> Resp
        Policy -.-> Audit[(audit.jsonl)]
        ResRedact -.-> Audit
    end

    Guard -- "own credential" --> Up[MCP server<br/>JSON or SSE]
    Agent -- "client_credentials" --> Tok[/oauth/token<br/>/.well-known/jwks.json/]
    Tok -. "Ed25519 signed JWT" .-> Agent
```

The gateway is one process. Routes: `POST /oauth/token`, `GET /.well-known/jwks.json`, `GET /.well-known/oauth-authorization-server`, `/mcp/<upstream>` (POST, GET, DELETE), `GET /metrics`, `GET /healthz`.
