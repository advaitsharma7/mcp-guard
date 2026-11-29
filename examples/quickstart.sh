#!/usr/bin/env bash
# Runs the README quickstart end to end in a temporary directory and checks
# the results, so it doubles as a smoke test. Needs Go and curl.
#
#   ./examples/quickstart.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  rm -rf "$work"
}
trap cleanup EXIT

# The example config uses relative paths (dev-key.pem, audit.jsonl), so run
# from the temp directory to keep the repository clean.
(cd "$root" && go build -o "$work/bin/" ./cmd/...)
cd "$work"
./bin/mcp-guard-keygen -out dev-key.pem >/dev/null 2>&1

./bin/demo-mcp-server 2>demo.log &
pids+=($!)
./bin/mcp-guard -config "$root/examples/config.json" 2>guard.log &
pids+=($!)

for _ in $(seq 1 50); do
  curl -sf http://127.0.0.1:8080/healthz >/dev/null 2>&1 && break
  sleep 0.1
done

TOKEN=$(curl -s -u reader-agent:demo-reader-secret -d grant_type=client_credentials \
  http://127.0.0.1:8080/oauth/token | sed -E 's/.*"access_token":"([^"]+)".*/\1/')

rpc() {
  curl -s http://127.0.0.1:8080/mcp/demo \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -d "$1"
}

expect() { # expect <description> <output> <substring that must be present> [absent substring]
  if ! grep -qF -- "$3" <<<"$2"; then echo "FAIL: $1 (missing: $3)"; echo "$2"; exit 1; fi
  if [ -n "${4:-}" ] && grep -qF -- "$4" <<<"$2"; then echo "FAIL: $1 (unexpected: $4)"; echo "$2"; exit 1; fi
  echo "ok: $1"
}

out=$(rpc '{"jsonrpc":"2.0","id":2,"method":"tools/list"}')
expect "tools/list shows permitted tools only" "$out" '"search_docs"' '"delete_repo"'

out=$(rpc '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_docs","arguments":{"query":"deploy"}}}')
expect "result is redacted" "$out" '[REDACTED:email]' 'jane.doe@example.com'
expect "result is flagged" "$out" '[mcp-guard] Warning'

out=$(rpc '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_repo","arguments":{"name":"prod"}}}')
expect "forbidden call is denied" "$out" '"code":-32003'

expect "audit log has the denial" "$(cat audit.jsonl)" '"reason":"tool_not_permitted"' 'jane.doe@example.com'
echo "quickstart passed"
