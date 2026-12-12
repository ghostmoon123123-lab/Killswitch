#!/bin/sh
# Installs the Killswitch agent as a launchd daemon (runs as root at boot).
#   sudo sh agent/install/macos/install.sh
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo sh $0" >&2; exit 1; }
PY=""
for c in /Library/Frameworks/Python.framework/Versions/Current/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
  if [ -x "$c" ]; then PY=$c; break; fi
done
if [ -z "$PY" ] && /usr/bin/xcode-select -p >/dev/null 2>&1; then PY=/usr/bin/python3; fi
[ -n "$PY" ] || { echo "Install Python 3 (python.org installer, or: xcode-select --install) and re-run." >&2; exit 1; }
echo "Using $PY"

install -d -m 0755 /usr/local/lib/killswitch
install -m 0644 "$HERE/../../killswitch_agent.py" /usr/local/lib/killswitch/killswitch_agent.py
install -d -m 0700 "/Library/Application Support/Killswitch"
sed "s#__PYTHON__#$PY#" "$HERE/com.killswitch.agent.plist" > /Library/LaunchDaemons/com.killswitch.agent.plist
chown root:wheel /Library/LaunchDaemons/com.killswitch.agent.plist
chmod 0644 /Library/LaunchDaemons/com.killswitch.agent.plist
install -d -m 0755 /usr/local/sbin
cat > /usr/local/sbin/killswitch-agent <<WRAP
#!/bin/sh
exec $PY -I /usr/local/lib/killswitch/killswitch_agent.py "\$@"
WRAP
chmod 0755 /usr/local/sbin/killswitch-agent

if [ -f "/Library/Application Support/Killswitch/agent.json" ]; then
  chmod 0600 "/Library/Application Support/Killswitch/agent.json"
  launchctl bootout system/com.killswitch.agent 2>/dev/null || true
  launchctl bootstrap system /Library/LaunchDaemons/com.killswitch.agent.plist
  echo "Killswitch agent installed and started. Log: /Library/Logs/killswitch-agent.log"
else
  cat <<MSG
Killswitch agent installed. Next:
  sudo /usr/local/sbin/killswitch-agent enroll --server https://YOUR-WORKER.workers.dev --code CODE-FROM-PHONE --name "My Mac"
  sudo launchctl bootstrap system /Library/LaunchDaemons/com.killswitch.agent.plist
MSG
fi
