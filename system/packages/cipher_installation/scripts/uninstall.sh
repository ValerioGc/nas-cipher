#!/usr/bin/env bash
#
# Removes the encryption engine from the machine. The keys stay unless --purge asks for them.
# --purge asks to type 'delete' first, --yes next to it skips the question. The installation leaves
# this script in /usr/local/lib/nas-cipher.
#
#   sudo scripts/uninstall.sh [--purge [--yes]]

set -euo pipefail

readonly NAME=nas-cipher
readonly TOOLS_DIR=/usr/local/lib/nas-cipher
readonly GROUP=nas-cipher
purge=false
confirmed=false
for argument in "$@"; do
  case $argument in
    --purge) purge=true ;;
    --yes) confirmed=true ;;
    *) printf 'error: unknown option %s\n' "$argument" >&2 && exit 2 ;;
  esac
done

say() {
  step=$1
  printf '\n== %s\n' "$1"
}
fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

[[ $EUID -eq 0 ]] || fail "it has to run as root, with sudo $0 $*"

# Every step can be repeated, so a removal that stopped halfway is finished by running it again.
step='the start'
trap 'status=$?; ((status == 0)) || printf "error: the removal stopped at \"%s\", run it again to finish\n" "$step" >&2' EXIT

say "Service"
load=$(systemctl show "$NAME.service" --property=LoadState --value)
if [[ $load != not-found ]]; then
  systemctl disable --now "$NAME.service"
  rm -f "/etc/systemd/system/$NAME.service"
  systemctl daemon-reload
  echo "   stopped, disabled and unit removed"
else
  echo "   it was not installed"
fi
rm -rf /run/nas-cipher

say "Group of the socket"
if [[ -f $TOOLS_DIR/group-created ]] && getent group "$GROUP" >/dev/null; then
  groupdel "$GROUP"
  echo "   group removed"
else
  echo "   no group made by the installation"
fi

say "Binary"
rm -f "/usr/local/bin/$NAME" "$TOOLS_DIR/check.sh" "$TOOLS_DIR/group-created" "$TOOLS_DIR/uninstall.sh"
rmdir "$TOOLS_DIR" 2>/dev/null || true
echo "   binary and tools removed"

if $purge; then
  say "Keys"
  printf '   About to delete the keys of the NAS. Files encrypted with them open afterwards only\n'
  printf '   with the 24 words of the recovery key or with their own password.\n'
  if $confirmed; then
    answer=delete
  else
    read -r -p "   Type 'delete' to confirm: " answer
  fi
  if [[ $answer == delete ]]; then
    rm -rf "/var/lib/$NAME" "/var/lib/private/$NAME"
    echo "   keys removed"
  else
    echo "   cancelled, the keys stay"
  fi
else
  say "Keys"
  echo "   the keys stay, sudo $0 --purge removes them"
fi

printf '\nDone.\n'
