#!/usr/bin/env bash
# Notify Hub installer: install, upgrade, roll back and remove the server.
#
# Layout (PREFIX defaults to /opt/notifyhub):
#   $PREFIX/archive/notifyhub-<version>   every installed binary, versioned
#   $PREFIX/bin/notifyhub                 symlink to the active archive binary
#   $PREFIX/config/notifyhub.env          settings (created once, never overwritten)
#   $PREFIX/config/nginx-proxy.conf       nginx proxy headers incl. PROXY_SECRET (regenerated)
#   $PREFIX/config/apache-proxy.conf      the same for Apache (regenerated)
#   $PREFIX/scripts/cloudflare-sync.sh    Cloudflare IP/CA sync (RECEIVER_AUTH=cloudflare)
#   $PREFIX/data/                         state.json, admin key (owned by the service user)
#
# systemd runs $PREFIX/bin/notifyhub (the symlink), so switching versions is
# an atomic symlink swap plus a restart.
set -euo pipefail

PREFIX="${PREFIX:-/opt/notifyhub}"
SERVICE="${SERVICE:-notifyhub}"
# The service runs as whoever runs the installer: the user who invoked sudo,
# or the current user (root only if you're logged in as root). No user is
# created.
SVC_USER="${SVC_USER:-${SUDO_USER:-$(id -un 2>/dev/null || id -u)}}"
UNIT_DIR="${UNIT_DIR:-/etc/systemd/system}"
SYSTEMCTL="${SYSTEMCTL:-systemctl}"
CLI_LINK="${CLI_LINK-/usr/local/bin/notifyhub}"
KEEP="${KEEP:-5}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-30}"

ARCHIVE="$PREFIX/archive"
BIN_DIR="$PREFIX/bin"
LINK="$BIN_DIR/notifyhub"
HISTORY="$ARCHIVE/.activations"   # versions that came up healthy, oldest first
CONF_DIR="$PREFIX/config"
CONF="$CONF_DIR/notifyhub.env"
NGINX_SNIPPET="$CONF_DIR/nginx-proxy.conf"
APACHE_SNIPPET="$CONF_DIR/apache-proxy.conf"
DATA="$PREFIX/data"
UNIT="$UNIT_DIR/$SERVICE.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<EOF
Usage: $(basename "$0") <command> [options]

Commands:
  install [BINARY]      Install, or upgrade to, BINARY (default: the newest
                        notifyhub-*-linux-<arch> next to this script or in ../dist)
  upgrade [BINARY]      Same as install
  rollback [VERSION]    Switch back to the previous (or the given) archived version
  list                  List archived versions and mark the active one
  status                Show the active version, service state and health
  uninstall [--purge]   Remove the service, symlink and archive. --purge also
                        deletes config, data and the service user.

Options:
  --keep N      Archived versions to keep, including the active one (default $KEEP)
  --force       Replace an archived binary that has the same version but different content
  --no-start    Install files but don't (re)start the service
  --listen ADDR Set LISTEN in the config (e.g. 127.0.0.1:7865) before starting

Environment: PREFIX (default /opt/notifyhub), KEEP, HEALTH_TIMEOUT (seconds),
             CLI_LINK (default /usr/local/bin/notifyhub; set empty to skip)
EOF
}

log()  { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

need_root() {
  [[ ${NOTIFYHUB_INSTALL_NO_ROOT:-} == 1 ]] && return
  [[ $(id -u) -eq 0 ]] || die "run as root (sudo $0 $*)"
}

go_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    armv7l|armv6l) echo arm ;;
    *) die "unsupported architecture $(uname -m)" ;;
  esac
}

sha() { sha256sum "$1" | cut -d' ' -f1; }

active_target() { readlink "$LINK" 2>/dev/null || true; }

active_version() {
  local t; t="$(active_target)"
  if [[ -n $t ]]; then basename "$t" | sed 's/^notifyhub-//'; fi
}

find_binary() {
  local arch; arch="$(go_arch)"
  local found
  found="$( { ls -1 "$SCRIPT_DIR"/notifyhub-*-linux-"$arch" "$SCRIPT_DIR"/../dist/notifyhub-*-linux-"$arch" 2>/dev/null || true; } \
            | sort -V | tail -n1)"
  [[ -n $found ]] || die "no binary given and none found for linux-$arch (build one with: make build)"
  echo "$found"
}

# Resolve the service user's primary group. The user must already exist.
resolve_user() {
  id "$SVC_USER" >/dev/null 2>&1 || die "user $SVC_USER does not exist"
  SVC_GROUP="$(id -gn "$SVC_USER")"
  log "service runs as $SVC_USER:$SVC_GROUP"
}

own() { [[ ${NOTIFYHUB_INSTALL_NO_ROOT:-} == 1 ]] || chown "$@"; }

ensure_dirs() {
  install -d -m 0755 "$PREFIX" "$ARCHIVE" "$BIN_DIR"
  install -d -m 0750 "$CONF_DIR"
  own root:"$SVC_GROUP" "$CONF_DIR"
  [[ -f $CONF ]] && own root:"$SVC_GROUP" "$CONF"
  install -d -m 0700 "$DATA"
  # Recursive, so an install that previously ran as another user is handed over.
  own -R "$SVC_USER":"$SVC_GROUP" "$DATA"
}

new_secret() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }

# Last value of KEY in the config, without surrounding quotes.
conf_get() {
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$CONF" | tail -n1 \
    | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

# Bring an existing config up to date without changing the user's choices.
migrate_config() {
  if grep -Eq '^[[:space:]]*AUTH[[:space:]]*=' "$CONF"; then
    # AUTH=<bool> was split into SENDER_AUTH / RECEIVER_AUTH; keep the behaviour.
    local auth snd=none rcv=none
    auth="$(conf_get AUTH)"
    case "${auth,,}" in 1|true|yes|on) snd=key; rcv=token ;; esac
    sed -i -E "s/^[[:space:]]*AUTH[[:space:]]*=.*/# AUTH was replaced by SENDER_AUTH and RECEIVER_AUTH\nSENDER_AUTH=$snd\nRECEIVER_AUTH=$rcv/" "$CONF"
    warn "converted AUTH=$auth to SENDER_AUTH=$snd, RECEIVER_AUTH=$rcv in $CONF"
  fi
  if [[ -z $(conf_get PROXY_SECRET) ]]; then
    printf '\n# Shared with nginx through %s (added by the installer).\nPROXY_SECRET=%s\n' \
      "$NGINX_SNIPPET" "$(new_secret)" >>"$CONF"
    log "added PROXY_SECRET to $CONF"
  fi
  if [[ -z $(conf_get CF_EDGE_SECRET) ]]; then
    printf '\n# Used only with RECEIVER_AUTH=cloudflare; see deploy/cloudflare.md (added by the installer).\nCF_EDGE_SECRET=%s\n' \
      "$(new_secret)" >>"$CONF"
    log "added CF_EDGE_SECRET to $CONF"
  fi
}

# nginx include with the proxy headers, regenerated from the config on every
# install so it always carries the current PROXY_SECRET. Only nginx's master
# process (root) reads it.
write_nginx_snippet() {
  local secret; secret="$(conf_get PROXY_SECRET)"
  [[ $secret =~ ^[A-Za-z0-9._~+/=-]+$ ]] \
    || die "PROXY_SECRET in $CONF must be non-empty and use only [A-Za-z0-9._~+/=-]"
  local tmp; tmp="$(mktemp "$CONF_DIR/.nginx-proxy.conf.XXXXXX")"
  {
    echo "# Generated by the Notify Hub installer from $CONF; don't edit."
    echo "# Include inside each location that proxies to the hub."
    echo 'proxy_http_version 1.1;'
    echo 'proxy_set_header Host                      $host;'
    echo 'proxy_set_header X-Real-IP                 $remote_addr;'
    echo 'proxy_set_header X-Forwarded-For           $proxy_add_x_forwarded_for;'
    echo 'proxy_set_header X-Forwarded-Proto         $scheme;'
    echo "proxy_set_header X-NotifyHub-Proxy         \"$secret\";"
    echo 'proxy_set_header X-Client-Verify           $ssl_client_verify;'
    echo 'proxy_set_header X-Client-Cert-Fingerprint $ssl_client_fingerprint;'
    echo 'proxy_read_timeout 60s;'
  } >"$tmp"
  chmod 0600 "$tmp"
  own root:root "$tmp"
  if [[ -f $NGINX_SNIPPET ]] && cmp -s "$tmp" "$NGINX_SNIPPET"; then
    rm -f "$tmp"
  else
    mv -f "$tmp" "$NGINX_SNIPPET"
    log "wrote $NGINX_SNIPPET (reload nginx if it already includes it)"
  fi
}

# Apache equivalent of the nginx include (mod_headers). Apache's mod_proxy
# adds X-Forwarded-For with the client IP (as corrected by mod_remoteip), and
# the hub uses its right-most entry; a client-sent X-Real-IP is removed so it
# can't spoof the IP used for rate limiting. The mtls-mode headers are
# removed too: with Apache in front, use RECEIVER_AUTH=cloudflare or token.
write_apache_snippet() {
  local secret; secret="$(conf_get PROXY_SECRET)"
  local tmp; tmp="$(mktemp "$CONF_DIR/.apache-proxy.conf.XXXXXX")"
  {
    echo "# Generated by the Notify Hub installer from $CONF; don't edit."
    echo "# Include in the Apache <VirtualHost> that proxies to the hub (needs mod_headers)."
    echo "RequestHeader set X-NotifyHub-Proxy \"$secret\""
    echo 'RequestHeader unset X-Real-IP'
    echo 'RequestHeader unset X-Client-Verify'
    echo 'RequestHeader unset X-Client-Cert-Fingerprint'
  } >"$tmp"
  chmod 0600 "$tmp"
  own root:root "$tmp"
  if [[ -f $APACHE_SNIPPET ]] && cmp -s "$tmp" "$APACHE_SNIPPET"; then
    rm -f "$tmp"
  else
    mv -f "$tmp" "$APACHE_SNIPPET"
    log "wrote $APACHE_SNIPPET (reload Apache if it already includes it)"
  fi
}

# --listen: make LISTEN in the config match, replacing or adding the line.
set_listen() {
  [[ -n ${LISTEN_ADDR:-} ]] || return 0
  if [[ $(conf_get LISTEN) == "$LISTEN_ADDR" ]]; then
    return 0
  fi
  if grep -Eq '^[[:space:]]*LISTEN[[:space:]]*=' "$CONF"; then
    sed -i -E "s|^[[:space:]]*LISTEN[[:space:]]*=.*|LISTEN=$LISTEN_ADDR|" "$CONF"
  else
    printf '\nLISTEN=%s\n' "$LISTEN_ADDR" >>"$CONF"
  fi
  log "set LISTEN=$LISTEN_ADDR in $CONF"
}

link_cli() {
  [[ -n $CLI_LINK ]] || return 0
  if [[ -e $CLI_LINK && ! -L $CLI_LINK ]]; then
    warn "$CLI_LINK exists and isn't a symlink; not touching it"
    return 0
  fi
  install -d -m 0755 "$(dirname "$CLI_LINK")"
  ln -sfn "$LINK" "$CLI_LINK"
}

# Helper scripts shipped next to this installer (repo deploy/ or a release
# tarball) go to $PREFIX/scripts.
install_scripts() {
  local f
  for f in cloudflare-sync.sh; do
    if [[ -f $SCRIPT_DIR/$f ]]; then
      install -d -m 0755 "$PREFIX/scripts"
      install -m 0755 "$SCRIPT_DIR/$f" "$PREFIX/scripts/$f"
    fi
  done
}

write_config() {
  if [[ -f $CONF ]]; then
    log "keeping existing config $CONF"
    return
  fi
  log "writing default config $CONF"
  local tmp; tmp="$(mktemp "$CONF_DIR/.notifyhub.env.XXXXXX")"
  cat >"$tmp" <<EOF
# Notify Hub settings. Real environment variables override these.
# Restart after changes: systemctl restart $SERVICE

# Address the server binds to. Keep it on loopback; nginx is the public face.
LISTEN=127.0.0.1:8080

# State, VAPID keys and the admin key live here.
DATA_DIR=$DATA

# Senders (POST /api/notify): key = bearer sender key required; none = open.
SENDER_AUTH=key

# Receivers (the app and admin API):
#   mtls       client certificate checked by nginx (sudo notifyhub cert issue NAME)
#   cloudflare client certificate checked by Cloudflare's proxy (deploy/cloudflare.md)
#   token      pairing codes and device tokens
#   none       open
RECEIVER_AUTH=mtls

# Shared with nginx through $NGINX_SNIPPET so that only nginx can vouch
# for a client certificate. Generated at install; keep it secret.
PROXY_SECRET=$(new_secret)

# RECEIVER_AUTH=cloudflare only: the value a Cloudflare transform rule sends
# in X-NotifyHub-Edge, so traffic routed through other Cloudflare zones is
# refused. Generated at install; keep it secret.
CF_EDGE_SECRET=$(new_secret)

# Lifetime of issued client certificates.
# CERT_DAYS=730

# Contact sent to push services in VAPID signatures (mailto: or https: URL).
VAPID_SUBJECT=mailto:admin@example.com

# Behind nginx: take the client IP from X-Real-IP for rate limiting.
TRUST_PROXY=true

# Rate limits per minute (nginx limits sit in front of these).
# NOTIFY_RATE_PER_IP=60      # POST /api/notify per client IP
# NOTIFY_RATE_GLOBAL=120     # notifications per minute across all senders
# API_RATE_PER_IP=300        # app / admin API per client IP

# TOKEN_TTL_MINUTES=15       # sender registration-token lifetime
# HISTORY_MAX=500            # inbox size
# ADMIN_KEY=                 # supply the admin key instead of data/admin-key.txt

# Only used with RECEIVER_AUTH=token:
# AUTO_PAIR=false            # issue device tokens without approval
# PAIR_TTL_MINUTES=10
EOF
  chmod 0640 "$tmp"
  own root:"$SVC_GROUP" "$tmp"
  mv -f "$tmp" "$CONF"
}

write_unit() {
  local tmp; tmp="$(mktemp "$UNIT_DIR/.$SERVICE.service.XXXXXX")"
  cat >"$tmp" <<EOF
# Managed by the Notify Hub installer; it is rewritten on every install.
# Put local changes in a drop-in: systemctl edit $SERVICE
[Unit]
Description=Notify Hub (Web Push notification hub)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SVC_USER
Group=$SVC_GROUP
# Runs the symlink, not an archived binary, so upgrades are a link swap.
ExecStart=$LINK -config $CONF serve
Restart=on-failure
RestartSec=2s
TimeoutStopSec=30s
UMask=0077

NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$DATA
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$tmp"
  if [[ -f $UNIT ]] && cmp -s "$tmp" "$UNIT"; then
    rm -f "$tmp"
  else
    mv -f "$tmp" "$UNIT"
    log "wrote $UNIT"
  fi
}

# Atomically point the symlink at an archived binary.
switch_to() {
  local target="$1"
  ln -sfn "$target" "$BIN_DIR/.notifyhub.new"
  mv -Tf "$BIN_DIR/.notifyhub.new" "$LINK"
  touch -h "$target" 2>/dev/null || true  # newest-activated sorts first when pruning
  touch "$target"
}

record_activation() {
  echo "$1" >>"$HISTORY"
  # keep the file short
  if (( $(wc -l <"$HISTORY") > 50 )); then
    tail -n 50 "$HISTORY" >"$HISTORY.tmp" && mv -f "$HISTORY.tmp" "$HISTORY"
  fi
}

# The last version that ran healthy before the current one and still exists.
previous_version() {
  local cur="$1" v
  [[ -f $HISTORY ]] || return 0
  while IFS= read -r v; do
    if [[ -n $v && $v != "$cur" && -f $ARCHIVE/notifyhub-$v ]]; then echo "$v"; return 0; fi
  done < <(tac "$HISTORY")
}

backup_state() {
  local ver="$1"
  [[ -f $DATA/state.json ]] || return 0
  local dir="$DATA/backups"
  install -d -m 0700 "$dir"
  own "$SVC_USER":"$SVC_GROUP" "$dir"
  local dst; dst="$dir/state-$(date +%Y%m%d-%H%M%S)-before-$ver.json"
  cp -p "$DATA/state.json" "$dst"
  # keep the 10 newest backups
  ls -1t "$dir"/state-*.json 2>/dev/null | tail -n +11 | xargs -r rm -f
}

wait_healthy() {
  local want="$1" deadline=$((SECONDS + HEALTH_TIMEOUT)) out=""
  while (( SECONDS < deadline )); do
    if out="$("$LINK" -config "$CONF" healthcheck 2>/dev/null)"; then
      if [[ $out == *"\"version\":\"$want\""* ]]; then
        return 0
      fi
    fi
    sleep 1
  done
  [[ -n $out ]] && warn "last health response: $out"
  return 1
}

restart_and_verify() {
  local ver="$1"
  "$SYSTEMCTL" daemon-reload
  "$SYSTEMCTL" enable "$SERVICE" >/dev/null 2>&1 || "$SYSTEMCTL" enable "$SERVICE"
  log "restarting $SERVICE"
  "$SYSTEMCTL" restart "$SERVICE"
  if wait_healthy "$ver"; then
    log "$SERVICE $ver is healthy"
    return 0
  fi
  return 1
}

prune() {
  local current; current="$(active_target)"
  local n=0 f
  while IFS= read -r f; do
    [[ -z $f ]] && continue
    n=$((n + 1))
    if (( n > KEEP )) && [[ $f != "$current" ]]; then
      log "pruning old version $(basename "$f")"
      rm -f "$f"
    fi
  done < <(ls -1t "$ARCHIVE"/notifyhub-* 2>/dev/null || true)
}

cmd_install() {
  local src="${1:-}"
  [[ -n $src ]] || src="$(find_binary)"
  [[ -f $src ]] || die "binary not found: $src"
  [[ -x $src ]] || chmod +x "$src" 2>/dev/null || true

  local ver
  ver="$("$src" version 2>/dev/null)" || die "$src doesn't run on this machine (wrong architecture?)"
  [[ $ver =~ ^[0-9A-Za-z][0-9A-Za-z._+-]*$ ]] || die "unexpected version string from $src: $ver"

  need_root install
  local prev prev_ver
  prev="$(active_target)"
  prev_ver="$(active_version)"
  if [[ -n $prev_ver ]]; then
    log "upgrading $prev_ver -> $ver"
  else
    log "installing $ver into $PREFIX"
  fi

  resolve_user
  ensure_dirs
  write_config
  migrate_config
  set_listen
  write_nginx_snippet
  write_apache_snippet

  local dst="$ARCHIVE/notifyhub-$ver" added=0
  if [[ -f $dst ]]; then
    if [[ $(sha "$dst") == "$(sha "$src")" ]]; then
      log "archive already has $ver (identical)"
    elif [[ ${FORCE:-0} == 1 ]]; then
      warn "replacing archived $ver with a different build (--force)"
      install -m 0755 "$src" "$dst.tmp" && mv -f "$dst.tmp" "$dst"
    else
      die "archive already has a different build of $ver; bump the version or use --force"
    fi
  else
    install -m 0755 "$src" "$dst.tmp"
    mv -f "$dst.tmp" "$dst"
    own root:root "$dst"
    added=1
    log "archived $dst"
  fi

  write_unit
  link_cli
  install_scripts
  backup_state "$ver"
  switch_to "$dst"
  log "$LINK -> $dst"

  if [[ ${NO_START:-0} == 1 ]]; then
    "$SYSTEMCTL" daemon-reload
    record_activation "$ver"
    log "not starting the service (--no-start)"
  elif restart_and_verify "$ver"; then
    record_activation "$ver"
  else
    if [[ -n $prev && -f $prev && $prev != "$dst" ]]; then
      warn "$ver failed its health check; rolling back to $prev_ver"
      switch_to "$prev"
      if (( added )); then
        rm -f "$dst"
        warn "removed the failed build $dst"
      fi
      if restart_and_verify "$prev_ver"; then
        die "upgrade to $ver failed and was rolled back to $prev_ver (see: journalctl -u $SERVICE)"
      fi
      die "upgrade to $ver failed, and $prev_ver didn't come back healthy either (see: journalctl -u $SERVICE)"
    fi
    die "$SERVICE $ver failed its health check (see: journalctl -u $SERVICE)"
  fi

  prune
  if [[ -z $prev_ver ]]; then
    cat <<EOF

Notify Hub $ver is installed.
  Config:              $CONF
  Data:                $DATA
  Client CA for nginx: $DATA/ca/ca.pem
  nginx proxy headers: $NGINX_SNIPPET
  Service:             systemctl status $SERVICE

Next:
  1. Set VAPID_SUBJECT in the config, then: systemctl restart $SERVICE
  2. Set up nginx from deploy/nginx-notifyhub.conf and reload it.
  3. Issue a certificate for your phone:  sudo notifyhub cert issue "My iPhone"
     Install it on the phone, open the site, and add it to the Home Screen.
EOF
  fi
}

cmd_rollback() {
  need_root rollback
  local want="${1:-}"
  local current; current="$(active_target)"
  local cur_ver; cur_ver="$(active_version)"
  if [[ -z $want ]]; then
    want="$(previous_version "$cur_ver")"
    [[ -n $want ]] || die "no earlier healthy version in $ARCHIVE to roll back to (see: $0 list)"
  fi
  local target="$ARCHIVE/notifyhub-$want"
  [[ -f $target ]] || die "version $want is not in $ARCHIVE (see: $0 list)"
  [[ $target != "$current" ]] || die "$want is already active"
  log "rolling back $cur_ver -> $want"
  switch_to "$target"
  if restart_and_verify "$want"; then
    record_activation "$want"
    return 0
  fi
  if [[ -n $current && -f $current ]]; then
    warn "$want didn't come up healthy; switching back to $cur_ver"
    switch_to "$current"
    restart_and_verify "$cur_ver" || warn "$cur_ver didn't come back healthy either"
  fi
  die "rollback to $want failed (see: journalctl -u $SERVICE)"
}

cmd_list() {
  local current; current="$(active_target)"
  local f
  [[ -d $ARCHIVE ]] || { echo "nothing installed in $PREFIX"; return; }
  while IFS= read -r f; do
    [[ -z $f ]] && continue
    local mark="  "
    [[ $f == "$current" ]] && mark="* "
    printf '%s%-24s %s\n' "$mark" "$(basename "$f" | sed 's/^notifyhub-//')" "$(date -r "$f" '+%Y-%m-%d %H:%M')"
  done < <(ls -1t "$ARCHIVE"/notifyhub-* 2>/dev/null || true)
}

cmd_status() {
  echo "prefix:   $PREFIX"
  echo "active:   $(active_version || true) ($(active_target))"
  echo "service:  $("$SYSTEMCTL" is-active "$SERVICE" 2>/dev/null || true)"
  if [[ -x $LINK ]]; then
    echo "health:   $("$LINK" -config "$CONF" healthcheck 2>&1 || true)"
  fi
}

cmd_uninstall() {
  need_root uninstall
  local purge=0
  [[ ${1:-} == --purge ]] && purge=1
  "$SYSTEMCTL" disable --now "$SERVICE" 2>/dev/null || true
  rm -f "$UNIT"
  "$SYSTEMCTL" daemon-reload || true
  if [[ -n $CLI_LINK && -L $CLI_LINK && $(readlink "$CLI_LINK") == "$LINK" ]]; then rm -f "$CLI_LINK"; fi
  rm -f "$LINK"
  rm -rf "$ARCHIVE" "$PREFIX/scripts"
  rmdir "$BIN_DIR" 2>/dev/null || true
  if (( purge )); then
    rm -rf "$PREFIX"
    log "removed $PREFIX (no users are removed)"
  else
    log "removed service and binaries; kept $CONF_DIR and $DATA (use --purge to delete)"
  fi
}

main() {
  local cmd="${1:-}"
  [[ $# -gt 0 ]] && shift
  local args=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --keep) [[ ${2:-} =~ ^[1-9][0-9]*$ ]] || die "--keep needs a positive number"; KEEP="$2"; shift 2 ;;
      --force) FORCE=1; shift ;;
      --listen) [[ ${2:-} =~ ^[^[:space:]]+:[0-9]{1,5}$ ]] || die "--listen needs HOST:PORT"; LISTEN_ADDR="$2"; shift 2 ;;
      --no-start) NO_START=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) args+=("$1"); shift ;;
    esac
  done
  case "$cmd" in
    install|upgrade) cmd_install "${args[@]+"${args[@]}"}" ;;
    rollback) cmd_rollback "${args[@]+"${args[@]}"}" ;;
    list) cmd_list ;;
    status) cmd_status ;;
    uninstall) cmd_uninstall "${args[@]+"${args[@]}"}" ;;
    -h|--help|help|"") usage ;;
    *) usage; exit 2 ;;
  esac
}

main "$@"
