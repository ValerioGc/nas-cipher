#!/usr/bin/env bash
#
# Checks that the encryption engine is installed and answers, without changing anything.
#
#   sudo scripts/check.sh

set -uo pipefail

readonly NAME=nas-cipher
readonly SOCKET=/run/nas-cipher/cipher.sock
readonly KEYS=/var/lib/private/nas-cipher/keys
problems=0

ok() { printf '  [ok]   %s\n' "$1"; }
no() {
  printf '  [KO]   %s\n' "$1"
  problems=$((problems + 1))
}
skip() { printf '  [--]   %s\n' "$1"; }

printf '\n== Installation\n'
[[ -x /usr/local/bin/$NAME ]] && ok "binary installed" || no "binary missing from /usr/local/bin"
[[ -f /etc/systemd/system/$NAME.service ]] && ok "unit installed" || no "unit missing"
getent group nas-cipher >/dev/null && ok "group of the socket present" || no "group nas-cipher missing, the engine does not start (run install.sh again)"
getent passwd nas-os >/dev/null && ok "user of the launcher present" || no "user nas-os missing, install the launcher"
systemctl is-enabled --quiet "$NAME" && ok "enabled at boot" || skip "not enabled, the security center turns it on"

printf '\n== Service\n'
if systemctl is-active --quiet "$NAME"; then
  ok "service running"
  [[ $(stat -c '%U:%G:%a' /run/nas-cipher 2>/dev/null) == nas-os:nas-cipher:770 ]] &&
    ok "socket folder owned by the launcher and the group nas-cipher" ||
    no "socket folder /run/nas-cipher with the wrong owner or permissions"
  if [[ $EUID -ne 0 ]]; then
    skip "sudo is needed to reach the socket"
  elif command -v curl >/dev/null; then
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 --unix-socket "$SOCKET" http://cipher/health || true)
    [[ $code == 200 ]] && ok "/health answers 200" || no "/health does not answer (code ${code:-none})"
  else
    skip "curl not available"
  fi
else
  skip "service not running"
fi

printf '\n== Keys\n'
if [[ $EUID -ne 0 ]]; then
  skip "sudo is needed to look at the keys"
elif [[ -f $KEYS/default.key && -f $KEYS/recovery.pub ]]; then
  ok "default key and recovery key present"
else
  skip "no keys yet, the activation in the security center creates them"
fi

printf '\n'
if [[ $problems -eq 0 ]]; then
  printf 'All in order.\n'
else
  printf '%d things to fix. Run sudo ./install.sh again.\n' "$problems"
  exit 1
fi
