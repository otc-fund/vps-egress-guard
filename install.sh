#!/usr/bin/env bash
# Install the egress guard on a VPS, over ssh. The login needs passwordless sudo.
#   bash install.sh ssh user@your-server
#   bash install.sh ssh -i ~/.ssh/my_key user@your-server
# Uses ./egress-guard.conf if you made one, otherwise the example. An existing
# /etc/egress-guard.conf on the server is NEVER overwritten.
set -euo pipefail
cd "$(dirname "$0")"
SSH=("$@")
[ ${#SSH[@]} -gt 0 ] || { echo "usage: $0 <ssh command>, e.g. $0 ssh user@your-server" >&2; exit 1; }

CONF=egress-guard.conf
[ -e "$CONF" ] || CONF=egress-guard.conf.example

TMP=$("${SSH[@]}" 'mktemp -d')
for f in egress-guard.py egress-guard.service egress-guard.timer; do
  "${SSH[@]}" "cat > '$TMP/$f'" < "$f"
done
"${SSH[@]}" "cat > '$TMP/egress-guard.conf'" < "$CONF"
"${SSH[@]}" "set -e
cd '$TMP'
sudo install -m 755 egress-guard.py /usr/local/sbin/egress-guard.py
[ -e /etc/egress-guard.conf ] || sudo install -m 644 egress-guard.conf /etc/egress-guard.conf
sudo install -m 644 egress-guard.service egress-guard.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now egress-guard.timer
sudo systemctl start egress-guard.service
sudo cat /var/lib/egress-guard/status.json
cd /
rm -rf '$TMP'"
