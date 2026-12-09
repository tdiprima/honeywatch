#!/usr/bin/env bash
# Stage 5: install honeywatch as a command and run it as a background service.
#
# Usage:
#   go build                 # as your normal user, builds ./honeywatch
#   sudo ./install_service.sh
#
# Afterwards:
#   systemctl status honeywatch
#   journalctl -u honeywatch -f          # live alerts
#   grep honeywatch /var/log/syslog      # syslog copies

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "run this with sudo" >&2
    exit 1
fi

HERE="$(cd "$(dirname "$0")" && pwd)"

if [[ ! -x "$HERE/honeywatch" ]]; then
    echo "no honeywatch binary in $HERE; run 'go build' first (without sudo)" >&2
    exit 1
fi

install -m 755 "$HERE/honeywatch" /usr/local/bin/honeywatch
rm -f /usr/local/lib/honeywatch.py    # left over from the Python version
echo "installed /usr/local/bin/honeywatch"

install -m 644 "$HERE/honeywatch.service" /etc/systemd/system/honeywatch.service
systemctl daemon-reload
systemctl enable honeywatch
systemctl restart honeywatch          # picks up a new binary on reinstall
echo "service started"
systemctl --no-pager status honeywatch | head -5
