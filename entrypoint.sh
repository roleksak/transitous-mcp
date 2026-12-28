#!/bin/bash
# Starts the Node MCP server (127.0.0.1:3000) and the public OAuth gateway
# (port 8080). If one of them stops, the script stops the other one and exits,
# so that Fly.io restarts the machine.
set -euo pipefail

PORT=3000 MCP_HOST=127.0.0.1 node /app/dist/index.js &
node_pid=$!

/usr/local/bin/gateway &
gw_pid=$!

trap 'kill -TERM "$node_pid" "$gw_pid" 2>/dev/null || true' TERM INT

wait -n "$node_pid" "$gw_pid"
status=$?
echo "entrypoint: a process stopped (status $status), stopping the machine" >&2
kill -TERM "$node_pid" "$gw_pid" 2>/dev/null || true
wait || true
exit 1
