#!/usr/bin/env bash
# Send a notification through Notify Hub.
#   NOTIFYHUB_URL=https://notify.example.com NOTIFYHUB_KEY=<senderKey> scripts/notify.sh "Build finished" [title] [url]
# NOTIFYHUB_KEY: sender key (required unless the hub has SENDER_AUTH=none)
# NOTIFYHUB_SENDER: sender name, used only with SENDER_AUTH=none
set -euo pipefail
: "${NOTIFYHUB_URL:?set NOTIFYHUB_URL}"
body="${1:?usage: notify.sh MESSAGE [TITLE] [URL]}"
title="${2:-}"; url="${3:-}"
json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e ':a;N;$!ba;s/\n/\\n/g' -e 's/\t/\\t/g' -e 's/\r/\\r/g'; }
payload=$(printf '{"sender":"%s","title":"%s","body":"%s","url":"%s"}' \
  "$(json_escape "${NOTIFYHUB_SENDER:-$(hostname)}")" "$(json_escape "$title")" "$(json_escape "$body")" "$(json_escape "$url")")
args=(-fsS -X POST "${NOTIFYHUB_URL%/}/api/notify" -H "content-type: application/json" --data-binary "$payload")
[[ -n ${NOTIFYHUB_KEY:-} ]] && args+=(-H "authorization: Bearer $NOTIFYHUB_KEY")
curl "${args[@]}"
echo
