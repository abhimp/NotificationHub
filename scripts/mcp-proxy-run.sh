#!/usr/bin/env bash
# Run the MCP proxy and restart it whenever it exits, and publish where it
# listens as NOTIFY_MCP_PORT and NOTIFY_MCP_URL.
#
# macOS (launchd): see com.notifyhub.mcp-proxy.plist next to this script.
#   Runs in the foreground; publishes the variables with `launchctl setenv`,
#   so apps started afterwards see them.
# Linux (~/.profile):
#   eval "$(/path/to/scripts/mcp-proxy-run.sh --profile)"
#   Starts the proxy in the background unless it is already running, and
#   exports the variables into the login shell.
port=8765
url="http://127.0.0.1:$port/mcp"
proxy="$(dirname "$0")/mcp-local-proxy.py"

if [ "${1:-}" = --profile ]; then
  pidfile="${XDG_RUNTIME_DIR:-/tmp}/notifyhub-mcp-proxy-$(id -u).pid"
  if ! { [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; }; then
    log="${XDG_STATE_HOME:-$HOME/.local/state}/notifyhub-mcp-proxy.log"
    mkdir -p "$(dirname "$log")"
    nohup "$0" >>"$log" 2>&1 </dev/null &
    echo $! >"$pidfile"
  fi
  echo "export NOTIFY_MCP_PORT=$port NOTIFY_MCP_URL=$url"
  exit 0
fi

if [ "$(uname -s)" = Darwin ]; then
  launchctl setenv NOTIFY_MCP_PORT "$port"
  launchctl setenv NOTIFY_MCP_URL "$url"
fi
while true; do
  python3 "$proxy" --listen "127.0.0.1:$port"
  echo "mcp proxy exited ($?), restarting in 2s" >&2
  sleep 2
done
