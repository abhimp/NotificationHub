#!/usr/bin/env bash
# Send a notification through Notify Hub.
#   NOTIFYHUB_URL=https://notify.example.com NOTIFYHUB_KEY=<senderKey> scripts/notify.sh "Build finished" [title] [url]
set -euo pipefail
: "${NOTIFYHUB_URL:?set NOTIFYHUB_URL}"
: "${NOTIFYHUB_KEY:?set NOTIFYHUB_KEY to the sender key}"
body="${1:?usage: notify.sh MESSAGE [TITLE] [URL]}"
title="${2:-}"; url="${3:-}"
json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e ':a;N;$!ba;s/\n/\\n/g' -e 's/\t/\\t/g' -e 's/\r/\\r/g'; }
payload=$(printf '{"title":"%s","body":"%s","url":"%s"}' "$(json_escape "$title")" "$(json_escape "$body")" "$(json_escape "$url")")
curl -fsS -X POST "${NOTIFYHUB_URL%/}/api/notify" -H "content-type: application/json" \
  -H "authorization: Bearer $NOTIFYHUB_KEY" --data-binary "$payload"
echo
