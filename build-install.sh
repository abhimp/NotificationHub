#!/usr/bin/env bash
# Build Notify Hub from this checkout and install it, or update an existing
# install. The service listens on 127.0.0.1:7865.
#
# Usage: ./build-install.sh
#
# Run it as a normal user from the repo: the build runs as you, and the
# install step uses sudo. It builds whatever is checked out; check out a tag
# first (e.g. git checkout v0.1.1) to get a clean version number.
# Needs: git, make, Go 1.22+.
set -euo pipefail

LISTEN_ADDR="127.0.0.1:7865"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

for c in git make go; do
  command -v "$c" >/dev/null || die "$c is not installed"
done

if [[ $(id -u) -eq 0 ]]; then
  SUDO="${SUDO-}"
else
  SUDO="${SUDO-sudo}"
fi

arch="$(go env GOARCH)"
version="$(make -s version)"
bin="dist/notifyhub-$version-linux-$arch"

echo "==> building notifyhub $version for linux/$arch"
make build ARCHES="$arch"
[[ -x $bin ]] || die "build did not produce $bin"

echo "==> installing / updating"
$SUDO "$ROOT/deploy/install.sh" install --listen "$LISTEN_ADDR" "$ROOT/$bin"
