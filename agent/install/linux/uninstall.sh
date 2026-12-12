#!/bin/sh
# Removes the agent. Your config (/etc/killswitch) is kept unless you pass --purge.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "Run as root" >&2; exit 1; }
systemctl disable --now killswitch-agent 2>/dev/null || true
rm -f /etc/systemd/system/killswitch-agent.service /usr/local/sbin/killswitch-agent
rm -rf /usr/local/lib/killswitch
systemctl daemon-reload
if [ "${1:-}" = "--purge" ]; then rm -rf /etc/killswitch /var/lib/killswitch; echo "Config and state deleted."; fi
echo "Uninstalled. Also remove the laptop on the phone page."
