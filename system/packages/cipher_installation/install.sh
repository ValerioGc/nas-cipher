#!/usr/bin/env bash
#
# Installs the encryption engine of the NAS, the binary, its unit and its group.
#
#   sudo ./install.sh [--enable] [path/to/binary]
#   ./install.sh --dry-run        # prints the commands without running them
#
# It runs from the release package (`npm run release:package`), which puts the binary in bin/ next
# to this script. The launcher runs it with --enable when the engine is activated from the security
# center. Without --enable the unit is installed but not enabled, and an engine that was running
# starts again on the new binary.
#
# The keys in /var/lib/private/nas-cipher are never touched.

set -euo pipefail

readonly NAME=nas-cipher
readonly BINARY_TARGET=/usr/local/bin/nas-cipher
readonly UNIT_TARGET=/etc/systemd/system/nas-cipher.service
readonly TOOLS_DIR=/usr/local/lib/nas-cipher
readonly GROUP=nas-cipher
readonly LAUNCHER_USER=nas-os
readonly STORAGE_GROUP=nas-storage

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
dry_run=false
enable=false
binary_source=''

for argument in "$@"; do
  case $argument in
    --dry-run) dry_run=true ;;
    --enable) enable=true ;;
    -*) printf 'unknown option: %s\n' "$argument" >&2 && exit 2 ;;
    *) binary_source=$argument ;;
  esac
done
binary_source=${binary_source:-"$here/bin/nas-cipher"}

say() { printf '\n== %s\n' "$1"; }
fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

run() {
  if $dry_run; then
    printf '   [dry run] %s\n' "$*"
  else
    "$@"
  fi
}

if ! $dry_run; then
  [[ $EUID -eq 0 ]] || fail "it has to run as root, with sudo $0"
  getent passwd "$LAUNCHER_USER" >/dev/null || fail "user $LAUNCHER_USER missing, install the launcher first"
  getent group "$STORAGE_GROUP" >/dev/null || fail "group $STORAGE_GROUP missing, install the launcher first"
fi
[[ -f $binary_source ]] || fail "binary not found at $binary_source
  build it first:  cargo build --release
  or run this script from the release package (npm run release:package)"
command -v systemctl >/dev/null || fail "systemd is not available on this machine"
$dry_run && printf '\nDry run: no change will be applied.\n'

# Keep uninstallation available even if installation stops halfway through.
run install -d -m 0755 -o root -g root "$TOOLS_DIR"
run install -m 0755 -o root -g root "$here/scripts/uninstall.sh" "$TOOLS_DIR/uninstall.sh"

say "Group of the socket"
if getent group "$GROUP" >/dev/null; then
  echo "   group $GROUP already there"
else
  run groupadd --system "$GROUP"
  # Tells the removal that this installation made the group.
  run touch "$TOOLS_DIR/group-created"
fi

say "Binary"
was_active=false
systemctl is-active --quiet "$NAME" && was_active=true
run install -m 0755 -o root -g root "$binary_source" "$BINARY_TARGET"
echo "   $binary_source -> $BINARY_TARGET"

say "Tools on the machine"
run install -m 0755 -o root -g root "$here/scripts/check.sh" "$TOOLS_DIR/check.sh"
echo "   $TOOLS_DIR/check.sh and uninstall.sh"

say "Systemd unit"
run install -m 0644 -o root -g root "$here/files/nas-cipher.service" "$UNIT_TARGET"
run systemctl daemon-reload
if $enable; then
  run systemctl enable "$NAME"
  run systemctl restart "$NAME"
  echo "   $NAME started and enabled at boot"
elif $was_active; then
  run systemctl restart "$NAME"
  echo "   $NAME started again on the new binary"
else
  echo "   $NAME installed, not enabled, the security center turns it on"
fi

say "Done"
cat <<DONE
   status:     systemctl status $NAME
   log:        journalctl -u $NAME -f
   check:      sudo $TOOLS_DIR/check.sh
   turn off:   sudo systemctl disable --now $NAME
   keys:       /var/lib/private/$NAME/keys (not touched by this script)
DONE
