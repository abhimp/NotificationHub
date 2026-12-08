#!/usr/bin/env bash
# Install or update Notify Hub.
#
# Everything goes under /opt/notifyhub, except the systemd unit:
#   /opt/notifyhub/archive/notifyhub-<version>   every installed version
#   /opt/notifyhub/bin/notifyhub                 symlink to the active version
#   /opt/notifyhub/config/notifyhub.env          settings (created once)
#   /opt/notifyhub/config/apache-proxy.conf      Apache include with PROXY_SECRET
#   /opt/notifyhub/config/nginx-proxy.conf       nginx include with PROXY_SECRET
#   /opt/notifyhub/data/                         state and keys
#   /opt/notifyhub/scripts/                      helper scripts
#   /etc/systemd/system/notifyhub.service        runs the symlink
#
# Usage: sudo deploy/install.sh [--listen HOST:PORT] [BINARY]
#   BINARY defaults to the newest dist/notifyhub-*-linux-<arch> in the repo.
#   --listen sets LISTEN in the config.
set -euo pipefail

PREFIX=/opt/notifyhub
LINK=$PREFIX/bin/notifyhub
CONF=$PREFIX/config/notifyhub.env
UNIT=/etc/systemd/system/notifyhub.service
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

listen=""
src=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --listen) listen="${2:-}"; [[ $listen =~ ^[^[:space:]]+:[0-9]+$ ]] || die "--listen needs HOST:PORT"; shift 2 ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) src="$1"; shift ;;
  esac
done

[[ $(id -u) -eq 0 ]] || die "run as root: sudo $0"

if [[ -z $src ]]; then
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "unsupported architecture $(uname -m)" ;;
  esac
  src="$(ls -1 "$SCRIPT_DIR"/../dist/notifyhub-*-linux-"$arch" 2>/dev/null | sort -V | tail -n1 || true)"
  [[ -n $src ]] || die "no binary given and none found in dist/ (run: make build)"
fi
ver="$("$src" version)" || die "$src doesn't run on this machine"

# Directories
install -d -m 0755 "$PREFIX" "$PREFIX/archive" "$PREFIX/bin" "$PREFIX/scripts"
install -d -m 0700 "$PREFIX/config" "$PREFIX/data"

# Binary
dst="$PREFIX/archive/notifyhub-$ver"
cp "$src" "$dst.tmp" && chmod 0755 "$dst.tmp" && mv -f "$dst.tmp" "$dst"
log "archived $dst"

# Config (created once)
secret() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
if [[ ! -f $CONF ]]; then
  cat >"$CONF" <<EOF
LISTEN=127.0.0.1:7865
DATA_DIR=$PREFIX/data
SENDER_AUTH=key
RECEIVER_AUTH=cloudflare
PROXY_SECRET=$(secret)
CF_EDGE_SECRET=$(secret)
VAPID_SUBJECT=mailto:admin@example.com
EOF
  chmod 0600 "$CONF"
  log "wrote $CONF"
fi
if [[ -n $listen ]]; then
  if grep -q '^LISTEN=' "$CONF"; then
    sed -i "s|^LISTEN=.*|LISTEN=$listen|" "$CONF"
  else
    echo "LISTEN=$listen" >>"$CONF"
  fi
fi

# Proxy header includes for the web server (carry PROXY_SECRET)
proxy_secret="$(sed -n 's/^PROXY_SECRET=//p' "$CONF" | tail -n1)"
[[ -n $proxy_secret ]] || die "PROXY_SECRET is missing in $CONF"
cat >"$PREFIX/config/apache-proxy.conf" <<EOF
RequestHeader set X-NotifyHub-Proxy "$proxy_secret"
RequestHeader unset X-Real-IP
RequestHeader unset X-Client-Verify
RequestHeader unset X-Client-Cert-Fingerprint
EOF
cat >"$PREFIX/config/nginx-proxy.conf" <<EOF
proxy_http_version 1.1;
proxy_set_header Host                      \$host;
proxy_set_header X-Real-IP                 \$remote_addr;
proxy_set_header X-Forwarded-For           \$proxy_add_x_forwarded_for;
proxy_set_header X-NotifyHub-Proxy         "$proxy_secret";
proxy_set_header X-Client-Verify           \$ssl_client_verify;
proxy_set_header X-Client-Cert-Fingerprint \$ssl_client_fingerprint;
proxy_read_timeout 60s;
EOF
chmod 0600 "$PREFIX/config/apache-proxy.conf" "$PREFIX/config/nginx-proxy.conf"

# Helper scripts
if [[ -f $SCRIPT_DIR/cloudflare-sync.sh ]]; then
  install -m 0755 "$SCRIPT_DIR/cloudflare-sync.sh" "$PREFIX/scripts/"
fi

# Switch the symlink
ln -sfn "$dst" "$PREFIX/bin/.notifyhub.new"
mv -Tf "$PREFIX/bin/.notifyhub.new" "$LINK"
log "$LINK -> $dst"

# systemd unit
cat >"$UNIT" <<EOF
[Unit]
Description=Notify Hub
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$LINK -config $CONF serve
Restart=on-failure
RestartSec=2s

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl restart notifyhub
log "restarted notifyhub"

for _ in $(seq 1 10); do
  if out="$("$LINK" -config "$CONF" healthcheck 2>/dev/null)"; then
    log "running: $out"
    exit 0
  fi
  sleep 1
done
die "notifyhub is not answering; see: journalctl -u notifyhub -n 50"
