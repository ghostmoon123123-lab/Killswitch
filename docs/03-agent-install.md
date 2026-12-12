# 3. Install the agent on the laptop

The agent is one Python file, [`agent/killswitch_agent.py`](../agent/killswitch_agent.py),
standard library only. It runs as root / SYSTEM because destroying disk keys needs
that, so **read it**. It is written to be read in one sitting.

What it does: every 60 s (configurable) it sends an HTTPS request to your server
saying "I'm here, here is my readiness report", and executes any command that comes
back **only if** the command's signature verifies against the key derived from your
wipe passphrase. It opens no ports and accepts no inbound connections.

Every laptop starts in **DRY-RUN** mode: a wipe command is verified and reported
("here is exactly what I would have done") but nothing is erased. You switch to live
mode on the laptop itself, after testing ([5. Safe testing](05-safe-testing.md)).

## The wipe passphrase

During enrollment you choose a **wipe passphrase**. You type it on your phone to sign
a command, and the laptop checks the signature.

- **Make it different from** your login password and the server's owner password.
- **20+ characters.** Five or six random words is ideal, and plain ASCII is safest
  across keyboards. Password managers can generate word-based passphrases.
- **The server never sees it.** If you forget it, you cannot send commands; re-enroll
  to set a new one.
- **Enrollment derives a key from it** (PBKDF2-SHA256, 600,000 rounds). The laptop
  stores only that key, in a file only root / Administrators can read.

## Get an enrollment code

On the phone page: **Add a laptop → Create enrollment code**. It is valid for 15
minutes, works once, and the page shows the command to run.

The laptop name you pick is what you will **type to confirm a wipe**, so keep it
short and distinct (e.g. `ThinkPad`). Names must be unique.

---

## Linux

Needs `python3` and `cryptsetup` (installed on any LUKS system).

```sh
git clone <this repo> killswitch && cd killswitch
sudo sh agent/install/linux/install.sh        # installs /usr/local/sbin/killswitch-agent + systemd unit

sudo killswitch-agent detect                  # lists LUKS partitions, marks the one holding /
sudo killswitch-agent enroll \
  --server https://killswitch.<you>.workers.dev \
  --code XXXX-XXXX-XXXX-XXXX \
  --name "ThinkPad" \
  --target /dev/nvme0n1p3                     # the crypto_LUKS PARTITION, not /dev/mapper/...
sudo systemctl enable --now killswitch-agent
sudo killswitch-agent check                   # readiness + server reachability
journalctl -u killswitch-agent -f             # logs
```

Several encrypted partitions (e.g. a separate encrypted `/home`)? Repeat `--target`.

Files: `/etc/killswitch/agent.json` (config + signing key, 0600),
`/var/lib/killswitch/state.json` (which commands it has already handled).

## Windows

1. Install Python 3 from python.org. In the installer choose **Customize** and tick
   **Install Python for all users**, so it lands in `C:\Program Files\` where only
   admins can change it.
2. In an **elevated** PowerShell, from the repository folder:

```powershell
powershell -ExecutionPolicy Bypass -File agent\install\windows\install.ps1
$py = (Get-ChildItem "$env:ProgramFiles\Python3*\python.exe" | Select-Object -Last 1).FullName
$ks = "$env:ProgramData\Killswitch\killswitch_agent.py"
& $py $ks detect
& $py $ks enroll --server https://killswitch.<you>.workers.dev --code XXXX-XXXX-XXXX-XXXX --name "Surface" --target C:
Start-ScheduledTask -TaskName 'Killswitch Agent'
& $py $ks check
```

It runs as a scheduled task as SYSTEM at boot, restarting if it stops. Files live in
`C:\ProgramData\Killswitch\` (locked to SYSTEM + Administrators); the log is
`agent.log` there.

## macOS

Needs Python 3: either `xcode-select --install` (Apple's Command Line Tools) or the
python.org installer. With python.org, also run "Install Certificates.command" from
its folder in Applications. (The agent falls back to the system certificates
anyway.)

```sh
git clone <this repo> killswitch && cd killswitch
sudo sh agent/install/macos/install.sh
sudo killswitch-agent detect        # lists extra encrypted APFS volumes (optional targets)
sudo killswitch-agent enroll --server https://killswitch.<you>.workers.dev \
  --code XXXX-XXXX-XXXX-XXXX --name "MacBook"            # optionally: --target disk3s7
sudo launchctl bootstrap system /Library/LaunchDaemons/com.killswitch.agent.plist
sudo killswitch-agent check
tail -f /Library/Logs/killswitch-agent.log
```

On macOS a "wipe" deletes the extra encrypted APFS volumes you listed as targets
(never a system volume; the agent refuses those) and powers the Mac off, which
re-locks FileVault. To destroy the **system disk's** key, use **Find My → Erase This
Device** ([why](01-full-disk-encryption.md#turn-on-find-my-mac-this-is-the-macos-kill-switch-for-the-system-disk)).
The macOS backend is the least tested of the three: run the dummy-volume test in the
testing guide before relying on it.

---

## Agent commands

| Command | What it does |
|---|---|
| `detect` | List encrypted volumes that could be targets |
| `enroll …` | Register with the server and set the wipe passphrase (starts in dry-run) |
| `check` | Readiness checks + can it reach the server? Exit code 0 = ready |
| `run` | The background loop (the service runs this). `run --once` = one check-in |
| `set-mode live` / `set-mode dry-run` | Arm / disarm real wipes on this laptop (asks you to type `LIVE`) |
| `set-power-off on` / `off` | Power off after a wipe. **Leave on**; `off` is only for dummy-target tests |

Global option: `--config PATH` (defaults: `/etc/killswitch/agent.json`,
`C:\ProgramData\Killswitch\agent.json`, `/Library/Application Support/Killswitch/agent.json`).

## Updating / uninstalling

- **Update:** pull the repo and re-run the install script; the config is kept.
- **Uninstall:** `sudo sh agent/install/linux/uninstall.sh [--purge]`, or
  `agent\install\windows\uninstall.ps1 [-Purge]`, or on macOS
  `sudo launchctl bootout system/com.killswitch.agent` and delete the files listed
  above. Then **Remove from server** on the phone page.
- **Re-enroll** (new passphrase, new server…): remove the old entry on the phone
  page, then `enroll --force …`. The new key makes every old signature useless.

Next: [4. Using it from your phone](04-phone-trigger.md)
