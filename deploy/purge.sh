#!/usr/bin/env bash
# Remove everything earlier Notify Hub installers created:
#   - the notifyhub systemd service and /etc/systemd/system/notifyhub.service
#   - the /usr/local/bin/notifyhub symlink
#   - the "notifyhub" user and group (only if its home is /opt/notifyhub/data)
#   - the nftables tables inet notifyhub_cloudflare and inet notifyhub_ratelimit
#   - /opt/notifyhub
#
# Usage: sudo deploy/purge.sh
set -euo pipefail

[[ $(id -u) -eq 0 ]] || { echo "error: run as root: sudo $0" >&2; exit 1; }

if systemctl cat notifyhub >/dev/null 2>&1; then
  systemctl disable --now notifyhub >/dev/null 2>&1 || true
fi
rm -rf /etc/systemd/system/notifyhub.service /etc/systemd/system/notifyhub.service.d
systemctl daemon-reload
systemctl reset-failed notifyhub >/dev/null 2>&1 || true
echo "removed notifyhub service"

if [[ -L /usr/local/bin/notifyhub ]]; then
  rm -f /usr/local/bin/notifyhub
  echo "removed /usr/local/bin/notifyhub"
fi

if command -v nft >/dev/null 2>&1; then
  for t in notifyhub_cloudflare notifyhub_ratelimit; do
    if nft list table inet "$t" >/dev/null 2>&1; then
      nft delete table inet "$t"
      echo "deleted nftables table inet $t"
    fi
  done
fi

rm -rf /opt/notifyhub
echo "deleted /opt/notifyhub"

if [[ $(getent passwd notifyhub | cut -d: -f6) == /opt/notifyhub/data ]]; then
  userdel notifyhub
  getent group notifyhub >/dev/null && groupdel notifyhub
  echo "deleted user and group notifyhub"
fi
