#!/usr/bin/env bash
# Send a notification through Notify Hub.
#   NOTIFYHUB_URL=https://notify.example.com NOTIFYHUB_KEY=<senderKey> scripts/notify.sh "Build finished" [title] [url]
set -euo pipefail
: "${NOTIFYHUB_URL:?set NOTIFYHUB_URL}"
: "${NOTIFYHUB_KEY:?set NOTIFYHUB_KEY to the sender key}"
body="${1:?usage: notify.sh MESSAGE [TITLE] [URL]}"
title="${2:-}"; url="${3:-}"
# Plain bash (no sed), so it works the same on Linux and macOS.
json_escape() {
  local s=$1
  s=${s//\\/\\\\}; s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}; s=${s//$'\r'/\\r}; s=${s//$'\t'/\\t}
  printf '%s' "$s"
}
payload=$(printf '{"title":"%s","body":"%s","url":"%s"}' "$(json_escape "$title")" "$(json_escape "$body")" "$(json_escape "$url")")
curl -fsS -X POST "${NOTIFYHUB_URL%/}/api/notify" -H "content-type: application/json" \
  -H "authorization: Bearer $NOTIFYHUB_KEY" --data-binary "$payload"
echo
