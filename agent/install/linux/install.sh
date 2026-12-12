#!/bin/sh
# Installs the Killswitch agent as a systemd service.
#   sudo sh agent/install/linux/install.sh
# Re-run it after pulling a new version of the agent.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo sh $0" >&2; exit 1; }
PY=$(command -v python3 || true)
[ -n "$PY" ] || { echo "python3 is required (apt/dnf install python3)" >&2; exit 1; }
if ! command -v cryptsetup >/dev/null 2>&1 && [ ! -x /usr/sbin/cryptsetup ] && [ ! -x /sbin/cryptsetup ]; then
  echo "cryptsetup is required (apt install cryptsetup-bin / dnf install cryptsetup)" >&2; exit 1
fi

install -d -m 0755 /usr/local/lib/killswitch
install -m 0644 "$HERE/../../killswitch_agent.py" /usr/local/lib/killswitch/killswitch_agent.py
install -d -m 0700 /etc/killswitch /var/lib/killswitch
sed "s#/usr/bin/python3#$PY#" "$HERE/killswitch-agent.service" > /etc/systemd/system/killswitch-agent.service
chmod 0644 /etc/systemd/system/killswitch-agent.service
cat > /usr/local/sbin/killswitch-agent <<WRAP
#!/bin/sh
exec $PY -I /usr/local/lib/killswitch/killswitch_agent.py "\$@"
WRAP
chmod 0755 /usr/local/sbin/killswitch-agent
systemctl daemon-reload

if [ -f /etc/killswitch/agent.json ]; then
  chmod 0600 /etc/killswitch/agent.json
  systemctl enable killswitch-agent >/dev/null 2>&1
  systemctl restart killswitch-agent
  echo "Killswitch agent installed and (re)started. Logs: journalctl -u killswitch-agent -f"
else
  cat <<MSG
Killswitch agent installed. Next:
  sudo killswitch-agent detect
  sudo killswitch-agent enroll --server https://YOUR-WORKER.workers.dev --code CODE-FROM-PHONE \\
       --name "My laptop" --target /dev/YOUR-LUKS-PARTITION
  sudo systemctl enable --now killswitch-agent
MSG
fi
