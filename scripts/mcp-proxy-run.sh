#!/usr/bin/env bash
# Run the MCP proxy and restart it whenever it exits. Arguments go to the proxy.
proxy="$(dirname "$0")/mcp-local-proxy.py"
while true; do
  python3 "$proxy" "$@"
  echo "mcp proxy exited ($?), restarting in 2s" >&2
  sleep 2
done
