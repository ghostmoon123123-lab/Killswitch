#!/usr/bin/env python3
"""Killswitch agent: a manual, remote disk-encryption-key erase for your own laptop.

Runs in the background as root / Administrator. Every `interval_seconds` it checks in
with your Killswitch server. It does exactly one destructive thing, and only after it
verifies a command signed with a key derived from YOUR wipe passphrase (the server
never sees that passphrase): it destroys the disk-encryption key material on the
configured targets, then powers the machine off.

Never-wipe guarantees, by construction:
  * No timers, no dead-man switch, no "missed check-ins" logic. Losing the network, the
    server going away, errors, crashes and malformed replies all mean: do nothing.
  * The only call to Backend.wipe() is in Agent.execute_wipe(), reached only from a
    server-delivered command whose HMAC verifies against the key on this laptop.
  * New installs start in DRY-RUN mode. A wipe is only simulated until you run
    `set-mode live` on the laptop itself.

Backends:
  linux-luks         cryptsetup luksErase on LUKS1/LUKS2 devices (destroys every keyslot)
  windows-bitlocker  replaces every BitLocker protector with one random recovery password
                     that is never shown or stored, then shuts down
  macos              deletes the encrypted APFS volumes you list and powers off. macOS
                     offers no script-level way to destroy the system volume key; use
                     Find My -> Erase This Device for that (see docs).

Standard library only, Python 3.8+. Read it before you trust it: it runs as root.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import platform
import plistlib
import random
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0.0"
KDF_ITERATIONS = 600_000
MIN_PASSPHRASE_CHARS = 20
MAX_RESPONSE_BYTES = 256 * 1024
HEALTH_EVERY_SECONDS = 600

IS_WINDOWS = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")

RE_ID = re.compile(r"^[0-9a-f]{32}$")
RE_HEX64 = re.compile(r"^[0-9a-f]{64}$")

log = logging.getLogger("killswitch")


class AgentError(Exception):
    """A problem worth showing to the user as a one-line message."""


# --------------------------------------------------------------------------- paths


def default_paths():
    """(config, state, log file) for this OS. Config and state hold secrets: admin-only."""
    if IS_WINDOWS:
        base = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Killswitch")
        return (os.path.join(base, "agent.json"), os.path.join(base, "state.json"),
                os.path.join(base, "agent.log"))
    if IS_MAC:
        base = "/Library/Application Support/Killswitch"
        return base + "/agent.json", base + "/state.json", "/Library/Logs/killswitch-agent.log"
    return "/etc/killswitch/agent.json", "/var/lib/killswitch/state.json", None


# -------------------------------------------------------------------------- crypto

_WS = re.compile(r"[ \t\r\n]+")


def normalize_passphrase(passphrase: str) -> str:
    """Must match normalizePassphrase() in server/public/app.js exactly.

    NFKC so the same visible text gives the same bytes on every keyboard; runs of
    whitespace collapse to one space and the ends are trimmed, because phone
    keyboards like to add spaces.
    """
    return _WS.sub(" ", unicodedata.normalize("NFKC", passphrase)).strip(" ")


def derive_key(passphrase: str, salt_hex: str, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", normalize_passphrase(passphrase).encode("utf-8"),
                               bytes.fromhex(salt_hex), iterations, 32)


def hmac_hex(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def key_check_value(key: bytes, device_id: str) -> str:
    return hmac_hex(key, "ks1|keycheck|" + device_id)


def command_message(device_id: str, command_id: str, cmd: str, issued_at: int) -> str:
    return "ks1|cmd|%s|%s|%s|%d" % (device_id, command_id, cmd, issued_at)


def verify_command(cfg: dict, c: dict):
    """Return (True, "") if `c` is a well-formed command signed for this device."""
    cid, cmd, issued_at, mac = c.get("id"), c.get("cmd"), c.get("issued_at"), c.get("mac")
    if not isinstance(cid, str) or not RE_ID.match(cid):
        return False, "malformed command id"
    if cmd not in ("ping", "wipe"):
        return False, "unknown command %r" % (cmd,)
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        return False, "malformed issued_at"
    if not isinstance(mac, str) or not RE_HEX64.match(mac):
        return False, "missing or malformed signature"
    key = bytes.fromhex(cfg["mac_key"])
    expected = hmac_hex(key, command_message(cfg["device_id"], cid, cmd, issued_at))
    if not hmac.compare_digest(expected, mac):
        return False, ("bad signature: not signed with this laptop's wipe passphrase "
                       "(or the laptop was re-enrolled since)")
    return True, ""


# ---------------------------------------------------------------------- utilities


def now_ms() -> int:
    return int(time.time() * 1000)


def is_admin() -> bool:
    if IS_WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def run(cmd, timeout=60):
    """Run a command without a shell. Returns (returncode, stdout, stderr); never raises."""
    env = dict(os.environ)
    kwargs = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    else:
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        env["PATH"] = env.get("PATH", "") + ":/usr/sbin:/sbin:/usr/bin:/bin"
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, env=env, encoding="utf-8", errors="replace", **kwargs)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError as e:
        return 127, "", "not found: %s" % e
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %ss" % timeout
    except OSError as e:
        return 126, "", str(e)


def first_line(s: str, limit: int = 300) -> str:
    s = (s or "").strip().splitlines()
    return s[0][:limit] if s else ""


def save_json_atomic(path: str, data: dict) -> None:
    """Write JSON so that a crash leaves either the old or the new file, owner-only."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = "%s.tmp-%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise AgentError("%s: expected a JSON object" % path)
    return data


def check_server_url(url: str) -> str:
    u = urllib.parse.urlparse(url)
    if u.scheme == "https" and u.hostname:
        return url.rstrip("/")
    if u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"):
        return url.rstrip("/")  # local testing only
    raise AgentError("server must be an https:// URL (plain http is only allowed for localhost testing)")


# -------------------------------------------------------------------- server API


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ApiError(code, "server tried to redirect to %s; refusing" % newurl)


class Api:
    def __init__(self, server: str, token: str = None, ca_file: str = None):
        self.base = check_server_url(server)
        self.token = token
        ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
        if IS_MAC and not ca_file and ctx.cert_store_stats().get("x509_ca", 0) == 0 \
                and os.path.exists("/etc/ssl/cert.pem"):
            ctx.load_verify_locations("/etc/ssl/cert.pem")  # python.org builds ship without CAs
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())

    def post(self, path: str, payload: dict, timeout: float = 20) -> dict:
        headers = {"Content-Type": "application/json", "User-Agent": "killswitch-agent/" + VERSION}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(self.base + path, data=json.dumps(payload).encode("utf-8"),
                                     headers=headers, method="POST")
        try:
            with self.opener.open(req, timeout=timeout) as r:
                body = r.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as e:
            msg = "HTTP %d" % e.code
            try:
                msg = json.loads(e.read(8192).decode("utf-8", "replace")).get("error") or msg
            except Exception:
                pass
            raise ApiError(e.code, msg)
        except ApiError:
            raise
        except (urllib.error.URLError, OSError, ssl.SSLError) as e:
            raise ApiError(0, "cannot reach server: %s" % (getattr(e, "reason", None) or e))
        if len(body) > MAX_RESPONSE_BYTES:
            raise ApiError(0, "response too large")
        try:
            data = json.loads(body.decode("utf-8"))
        except ValueError:
            raise ApiError(0, "server sent invalid JSON")
        if not isinstance(data, dict):
            raise ApiError(0, "server sent unexpected JSON")
        return data


# ------------------------------------------------------------------------ backends


def check(name: str, ok: bool, detail: str) -> dict:
    return {"name": name, "ok": bool(ok), "detail": detail}


class Backend:
    """Interface: everything an OS-specific key destroyer must provide."""
    name = "base"
    needs_targets = True

    def detect(self) -> list:
        """Candidate targets, for the `detect` command: [{"target", "detail"}]."""
        return []

    def validate_target(self, target: str):
        """(ok, detail) for one configured target, checked before enrollment and on every health report."""
        raise NotImplementedError

    def preflight(self, targets: list) -> dict:
        """{"checks": [...], "warnings": [...]}: can a wipe of `targets` succeed right now?"""
        raise NotImplementedError

    def plan(self, targets: list) -> list:
        """Plain-language description of what wipe() would do (used by dry-run)."""
        raise NotImplementedError

    def wipe(self, targets: list) -> list:
        """Destroy key material. [{"target", "ok", "detail"}]. Must try every target even if one fails."""
        raise NotImplementedError

    def power_off(self) -> None:
        raise NotImplementedError


# ---- Linux / LUKS ---------------------------------------------------------------


class LinuxLuksBackend(Backend):
    name = "linux-luks"

    CRYPTSETUP_PATHS = ("/usr/sbin/cryptsetup", "/sbin/cryptsetup", "/usr/bin/cryptsetup", "/bin/cryptsetup")

    def __init__(self):
        self.cs = next((p for p in self.CRYPTSETUP_PATHS if os.path.exists(p)), "cryptsetup")

    def keyslots(self, dev: str):
        """(luks_version, active_keyslot_count). Raises AgentError if unreadable."""
        rc, out, err = run([self.cs, "luksDump", "--dump-json-metadata", dev], timeout=30)
        if rc == 0:
            try:
                return 2, len(json.loads(out).get("keyslots") or {})
            except ValueError:
                pass
        rc, out, err = run([self.cs, "luksDump", dev], timeout=30)
        if rc != 0:
            raise AgentError("cannot read LUKS header of %s: %s" % (dev, first_line(err) or "rc=%d" % rc))
        m = re.search(r"^Version:\s*(\d+)", out, re.M)
        version = int(m.group(1)) if m else 0
        if version == 1:
            return 1, len(re.findall(r"^Key Slot \d+: ENABLED", out, re.M))
        section = out.split("Keyslots:", 1)[1].split("Tokens:", 1)[0] if "Keyslots:" in out else ""
        return version, len(re.findall(r"^\s+\d+: luks2", section, re.M))

    def validate_target(self, target):
        if not os.path.exists(target):
            return False, "%s does not exist" % target
        rc, _, err = run([self.cs, "isLuks", target], timeout=30)
        if rc == 127:
            return False, "cryptsetup is not installed"
        if rc != 0:
            return False, "%s is not a LUKS device" % target
        try:
            version, n = self.keyslots(target)
        except AgentError as e:
            return False, str(e)
        if n == 0:
            return False, "LUKS%d, no active keyslots: already erased?" % version
        return True, "LUKS%d, %d active keyslot(s)" % (version, n)

    def _lsblk_names(self, dev: str, inverse: bool) -> list:
        """All device names below (or, with inverse, above) `dev`, with their TYPE."""
        args = ["lsblk", "-J", "-p", "-o", "NAME,TYPE"] + (["-s"] if inverse else []) + [dev]
        rc, out, _ = run(args, timeout=15)
        if rc != 0:
            return []
        found = []

        def walk(nodes):
            for n in nodes or []:
                found.append((n.get("name"), n.get("type")))
                walk(n.get("children"))
        try:
            walk(json.loads(out).get("blockdevices"))
        except ValueError:
            return []
        return found

    def _source_of(self, path: str) -> str:
        rc, out, _ = run(["findmnt", "-n", "-o", "SOURCE", "--nofsroot", "-T", path], timeout=15)
        return out.strip() if rc == 0 else ""

    def _covers(self, dev: str, targets: list) -> bool:
        real = {os.path.realpath(t) for t in targets}
        return any(os.path.realpath(name) in real for name, _ in self._lsblk_names(dev, inverse=True) if name)

    def _on_dm_crypt(self, dev: str) -> bool:
        return any(t == "crypt" for _, t in self._lsblk_names(dev, inverse=True))

    def preflight(self, targets):
        checks, warnings = [], []
        if not targets:
            checks.append(check("targets", False, "no LUKS devices configured"))
        for t in targets:
            ok, detail = self.validate_target(t)
            checks.append(check(t, ok, detail))
        root = self._source_of("/")
        if root.startswith("/dev/") and targets and not self._covers(root, targets):
            warnings.append("None of the targets holds the root filesystem (%s), so a wipe would leave "
                            "the system disk intact." % root)
        try:
            with open("/proc/swaps", encoding="utf-8") as f:
                swaps = [line.split()[0] for line in f.read().splitlines()[1:] if line.strip()]
        except OSError:
            swaps = []
        for s in swaps:
            if s.startswith("/dev/zram"):
                continue
            dev = s if s.startswith("/dev/") else self._source_of(s)
            if dev and not self._on_dm_crypt(dev):
                warnings.append("Swap %s is not encrypted: memory contents (and keys) can leak to it." % s)
        warnings.append("If you ever saved a LUKS header backup (cryptsetup luksHeaderBackup), it can undo "
                        "a wipe together with your passphrase. Keep it offline or delete it.")
        return {"checks": checks, "warnings": warnings}

    def plan(self, targets):
        steps = ["cryptsetup luksErase %s: destroy every keyslot, so the volume key is gone for good" % t
                 for t in targets]
        return steps + ["verify 0 keyslots remain, report to the server, then power off immediately "
                        "(clears the key still held in RAM)"]

    def wipe(self, targets):
        results = []
        for t in targets:
            try:
                rc, out, err = run([self.cs, "luksErase", "--batch-mode", t], timeout=120)
                try:
                    version, remaining = self.keyslots(t)
                    after = "LUKS%d, %d keyslot(s) remain" % (version, remaining)
                except AgentError as e:
                    remaining, after = -1, str(e)
                ok = rc == 0 and remaining == 0
                detail = "erased: " + after if ok else "luksErase rc=%d %s; %s" % (rc, first_line(err), after)
                results.append({"target": t, "ok": ok, "detail": detail})
            except Exception as e:  # keep going: other targets still matter
                results.append({"target": t, "ok": False, "detail": "error: %r" % e})
        return results

    def power_off(self):
        t = threading.Thread(target=os.sync, daemon=True)
        t.start()
        t.join(10)
        log.critical("powering off now")
        rc, _, err = run(["systemctl", "poweroff", "--force", "--force"], timeout=20)
        time.sleep(5)
        try:  # still alive: the kernel's emergency power-off
            with open("/proc/sysrq-trigger", "w") as f:
                f.write("o")
        except OSError as e:
            log.error("sysrq power-off failed: %s", e)
        time.sleep(5)
        run(["poweroff", "-f"], timeout=20)

    def detect(self):
        rc, out, _ = run(["lsblk", "-J", "-p", "-o", "NAME,TYPE,FSTYPE,SIZE,MOUNTPOINT"], timeout=15)
        if rc != 0:
            return []
        found = []

        def mounts(node):
            here = [node.get("mountpoint")] if node.get("mountpoint") else []
            for ch in node.get("children") or []:
                here += mounts(ch)
            return here

        def walk(nodes):
            for n in nodes or []:
                if n.get("fstype") == "crypto_LUKS":
                    m = mounts(n)
                    found.append({"target": n["name"], "detail": "LUKS, %s, holds: %s%s" % (
                        n.get("size"), ", ".join(m) or "nothing mounted",
                        "  <- your system disk" if "/" in m else "")})
                walk(n.get("children"))
        try:
            walk(json.loads(out).get("blockdevices"))
        except ValueError:
            pass
        return found


# ---- Windows / BitLocker ----------------------------------------------------------

_PS_PRELUDE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$NS = 'root/cimv2/Security/MicrosoftVolumeEncryption'
function KS-Vol([string]$d) {
  $v = Get-CimInstance -Namespace $NS -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='" + $d + "'")
  if ($null -eq $v) { throw ("No BitLocker-capable volume with drive letter " + $d) }
  return $v
}
function KS-Call($v, [string]$m, $a) {
  if ($null -eq $a) { return Invoke-CimMethod -InputObject $v -MethodName $m }
  return Invoke-CimMethod -InputObject $v -MethodName $m -Arguments $a
}
function KS-Status([string]$d) {
  $v = KS-Vol $d
  $ps = KS-Call $v 'GetProtectionStatus' $null
  $cs = KS-Call $v 'GetConversionStatus' $null
  $kp = KS-Call $v 'GetKeyProtectors' @{ KeyProtectorType = [uint32]0 }
  $prots = @()
  foreach ($id in @($kp.VolumeKeyProtectorID)) {
    if ($id) {
      $t = KS-Call $v 'GetKeyProtectorType' @{ VolumeKeyProtectorID = [string]$id }
      $prots += [pscustomobject]@{ id = [string]$id; type = [int]$t.KeyProtectorType }
    }
  }
  return [pscustomobject]@{ drive = $d; volumeType = [int]$v.VolumeType; protection = [int]$ps.ProtectionStatus;
    conversion = [int]$cs.ConversionStatus; percent = [double]$cs.EncryptionPercentage; protectors = @($prots) }
}
function KS-NewRecoveryPassword {
  # 8 groups of 6 digits, each a multiple of 11 below 720896: BitLocker's recovery password format.
  $b = New-Object byte[] 16
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $rng.GetBytes($b); $rng.Dispose()
  $g = @()
  for ($i = 0; $i -lt 8; $i++) { $g += ('{0:D6}' -f ([int][BitConverter]::ToUInt16($b, $i * 2) * 11)) }
  [Array]::Clear($b, 0, $b.Length)
  return ($g -join '-')
}
function KS-Wipe([string]$d, [bool]$lockData) {
  $steps = @()
  $v = KS-Vol $d
  $before = KS-Status $d
  if ($before.conversion -eq 0) { throw ($d + ' is not encrypted, so there is no key to destroy') }
  # 1. A fresh recovery password that is never displayed, logged or backed up.
  $np = KS-NewRecoveryPassword
  $r = KS-Call $v 'ProtectKeyWithNumericalPassword' @{ FriendlyName = 'killswitch'; NumericalPassword = $np }
  $np = $null
  if ($r.ReturnValue -ne 0) { throw ('ProtectKeyWithNumericalPassword failed: 0x{0:X8}' -f $r.ReturnValue) }
  $keep = [string]$r.VolumeKeyProtectorID
  $steps += 'added a random recovery password that was never shown or stored'
  # 2. If protection was suspended (key stored in the clear on disk), turn it back on.
  $e = KS-Call $v 'EnableKeyProtectors' $null
  $steps += ('re-enable protection: 0x{0:X8}' -f $e.ReturnValue)
  # 3. Delete every other protector: TPM, PIN, startup keys, old recovery passwords.
  foreach ($p in @($before.protectors)) {
    if ($p.id -ne $keep) {
      $x = KS-Call $v 'DeleteKeyProtector' @{ VolumeKeyProtectorID = $p.id }
      $steps += ('delete protector type {0}: 0x{1:X8}' -f $p.type, $x.ReturnValue)
    }
  }
  $after = KS-Status $d
  $only = (@($after.protectors).Count -eq 1) -and (@($after.protectors)[0].id -eq $keep)
  $locked = $false
  if ($lockData -and $after.volumeType -ne 0) {
    $l = KS-Call $v 'Lock' @{ ForceDismount = $true }
    $steps += ('lock data volume: 0x{0:X8}' -f $l.ReturnValue)
    $locked = ($l.ReturnValue -eq 0)
  }
  return [pscustomobject]@{ drive = $d; ok = ($only -and $after.protection -eq 1); onlyDiscardedProtector = $only;
    protection = $after.protection; volumeType = $after.volumeType; locked = $locked; steps = @($steps) }
}
"""

_BL_TYPES = {0: "unknown", 1: "TPM", 2: "external key", 3: "recovery password", 4: "TPM+PIN",
             5: "TPM+startup key", 6: "TPM+PIN+startup key", 7: "public key", 8: "passphrase",
             9: "TPM certificate", 10: "CNG/SID"}
_BL_CONVERSION = {0: "not encrypted", 1: "fully encrypted", 2: "encryption in progress",
                  3: "decryption in progress", 4: "encryption paused", 5: "decryption paused"}


def _as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


class WindowsBitLockerBackend(Backend):
    name = "windows-bitlocker"

    def _powershell(self):
        root = os.environ.get("SystemRoot", r"C:\Windows")
        return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")

    def ps(self, body: str, timeout: int = 90):
        script = _PS_PRELUDE + "\ntry { $out = & { " + body + " }\n" \
            "  [pscustomobject]@{ ok = $true; result = $out } | ConvertTo-Json -Depth 8 -Compress }\n" \
            "catch { [pscustomobject]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress }\n"
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        rc, out, err = run([self._powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                            "-EncodedCommand", encoded], timeout=timeout)
        lines = [ln for ln in out.strip().splitlines() if ln.strip().startswith("{")]
        if not lines:
            raise AgentError("PowerShell failed (rc=%d): %s" % (rc, first_line(err) or first_line(out)))
        data = json.loads(lines[-1])
        if not data.get("ok"):
            raise AgentError(data.get("error") or "PowerShell error")
        return data.get("result")

    @staticmethod
    def _drive(target: str) -> str:
        if not re.match(r"^[A-Za-z]:$", target or ""):
            raise AgentError("BitLocker targets are drive letters like C:")
        return target.upper()

    def status(self, target):
        return self.ps("KS-Status '%s'" % self._drive(target))

    def describe(self, st: dict):
        prots = _as_list(st.get("protectors"))
        kinds = sorted({_BL_TYPES.get(p.get("type"), "?") for p in prots})
        conv = _BL_CONVERSION.get(st.get("conversion"), "unknown state")
        if st.get("conversion") == 2:
            conv += " (%.0f%%)" % st.get("percent", 0)
        role = "system drive" if st.get("volumeType") == 0 else "data drive"
        prot = {1: "protection on", 0: "PROTECTION SUSPENDED"}.get(st.get("protection"), "protection unknown")
        return "%s, %s, %s; protectors: %s" % (role, conv, prot, ", ".join(kinds) or "none")

    def validate_target(self, target):
        try:
            st = self.status(target)
        except AgentError as e:
            return False, str(e)
        desc = self.describe(st)
        if st.get("conversion") != 1:
            return False, desc + ". It must be fully encrypted first."
        if not _as_list(st.get("protectors")):
            return False, desc
        return True, desc

    def preflight(self, targets):
        checks, warnings = [], []
        if not targets:
            checks.append(check("targets", False, "no drives configured"))
        for t in targets:
            try:
                st = self.status(t)
            except AgentError as e:
                checks.append(check(t, False, str(e)))
                continue
            ok, detail = self.validate_target(t)
            checks.append(check(t, ok, detail))
            types = {p.get("type") for p in _as_list(st.get("protectors"))}
            if st.get("protection") == 0 and st.get("conversion") == 1:
                warnings.append("%s: BitLocker protection is SUSPENDED, so the key sits in the clear on the disk "
                                "right now. Run: manage-bde -protectors -enable %s" % (t, t))
            if st.get("volumeType") == 0 and types and not types & {4, 5, 6}:
                warnings.append("%s unlocks with the TPM alone (no pre-boot PIN): a stolen, powered-off laptop "
                                "boots straight to the Windows login. Add a PIN: see docs/01-full-disk-encryption.md"
                                % t)
        warnings.append("After a test wipe, check account.microsoft.com/devices/recoverykey: no new key ID should "
                        "appear there. If one does, the wipe can be undone by anyone who has that account.")
        return {"checks": checks, "warnings": warnings}

    def plan(self, targets):
        out = []
        for t in targets:
            out += ["%s: add one new random 48-digit recovery password that is never shown, logged or uploaded" % t,
                    "%s: re-enable protection if suspended (removes any clear key)" % t,
                    "%s: delete every other protector (TPM, PIN, startup key, old recovery passwords, including "
                    "any copy saved to your Microsoft account)" % t]
        return out + ["shut down at once: the next boot asks for a recovery key nobody has"]

    def wipe(self, targets):
        results = []
        for t in targets:
            try:
                r = self.ps("KS-Wipe '%s' $true" % self._drive(t), timeout=180)
                steps = "; ".join(_as_list(r.get("steps")))
                ok = bool(r.get("ok"))
                results.append({"target": t, "ok": ok, "detail": ("all protectors replaced by one discarded "
                                "recovery password" if ok else "INCOMPLETE") + ". " + steps})
            except Exception as e:
                results.append({"target": t, "ok": False, "detail": "error: %s" % e})
        return results

    def power_off(self):
        log.critical("shutting down now")
        root = os.environ.get("SystemRoot", r"C:\Windows")
        run([os.path.join(root, "System32", "shutdown.exe"), "/s", "/f", "/t", "0"], timeout=30)

    def detect(self):
        try:
            vols = self.ps("@(Get-CimInstance -Namespace $NS -ClassName Win32_EncryptableVolume | "
                           "Where-Object { $_.DriveLetter } | ForEach-Object { KS-Status $_.DriveLetter })")
        except AgentError as e:
            return [{"target": "?", "detail": str(e)}]
        return [{"target": v.get("drive"), "detail": self.describe(v)} for v in _as_list(vols)]


# ---- macOS ------------------------------------------------------------------------


class MacBackend(Backend):
    name = "macos"
    needs_targets = False
    FORBIDDEN_MOUNTS = ("/", "/System/Volumes/Data")

    def _volumes(self):
        rc, out, err = run(["/usr/sbin/diskutil", "apfs", "list", "-plist"], timeout=60)
        if rc != 0:
            raise AgentError("diskutil apfs list failed: %s" % first_line(err))
        data = plistlib.loads(out.encode("utf-8"))
        for c in data.get("Containers", []):
            for v in c.get("Volumes", []):
                yield v

    def validate_target(self, target):
        dev = target[5:] if target.startswith("/dev/") else target
        try:
            vol = next((v for v in self._volumes() if v.get("DeviceIdentifier") == dev), None)
        except AgentError as e:
            return False, str(e)
        if vol is None:
            return False, "no APFS volume %s" % dev
        if vol.get("Roles"):
            return False, "%s has system role(s) %s; refusing" % (dev, ",".join(vol["Roles"]))
        if not (vol.get("FileVault") or vol.get("Encryption")):
            return False, "%s is not encrypted, so deleting it would not destroy a key" % dev
        rc, out, _ = run(["/usr/sbin/diskutil", "info", "-plist", dev], timeout=30)
        mount = plistlib.loads(out.encode("utf-8")).get("MountPoint", "") if rc == 0 else ""
        if mount in self.FORBIDDEN_MOUNTS:
            return False, "%s is mounted at %s; refusing" % (dev, mount)
        return True, "encrypted APFS volume %r (%s)" % (vol.get("Name"), mount or "not mounted")

    def preflight(self, targets):
        rc, out, err = run(["/usr/bin/fdesetup", "status"], timeout=30)
        fv_on = "FileVault is On" in out
        checks = [check("FileVault", fv_on, first_line(out) or first_line(err) or "unknown")]
        warnings = ["macOS gives scripts no way to destroy the system disk's FileVault key. For that, use "
                    "Find My, Erase This Device (a crypto-erase by the Secure Enclave). This agent powers the "
                    "Mac off so FileVault locks again, and deletes the extra encrypted volumes you list."]
        if "in progress" in out.lower():
            warnings.append("FileVault encryption is still in progress.")
        for t in targets:
            ok, detail = self.validate_target(t)
            checks.append(check(t, ok, detail))
        return {"checks": checks, "warnings": warnings}

    def plan(self, targets):
        return (["diskutil apfs deleteVolume %s (the volume and its keys are gone)" % t for t in targets]
                + ["power off: the FileVault key leaves memory and the disk needs your password again"])

    def wipe(self, targets):
        results = []
        for t in targets:
            ok, detail = self.validate_target(t)
            if not ok:
                results.append({"target": t, "ok": False, "detail": "skipped: " + detail})
                continue
            rc, out, err = run(["/usr/sbin/diskutil", "apfs", "deleteVolume", t], timeout=300)
            results.append({"target": t, "ok": rc == 0,
                            "detail": "deleted" if rc == 0 else "rc=%d %s" % (rc, first_line(err))})
        if not targets:
            results.append({"target": "system", "ok": True, "detail": "no extra volumes configured"})
        return results

    def power_off(self):
        log.critical("powering off now")
        run(["/sbin/shutdown", "-h", "now"], timeout=30)

    def detect(self):
        out = []
        try:
            for v in self._volumes():
                if not v.get("Roles") and (v.get("FileVault") or v.get("Encryption")):
                    out.append({"target": v.get("DeviceIdentifier"), "detail": "encrypted APFS volume %r" % v.get("Name")})
        except AgentError as e:
            out.append({"target": "?", "detail": str(e)})
        return out


BACKENDS = {b.name: b for b in (LinuxLuksBackend, WindowsBitLockerBackend, MacBackend)}


def get_backend(name: str = "auto") -> Backend:
    if name in (None, "", "auto"):
        name = "windows-bitlocker" if IS_WINDOWS else "macos" if IS_MAC else "linux-luks"
    if name not in BACKENDS:
        raise AgentError("unknown backend %r (choose from %s)" % (name, ", ".join(BACKENDS)))
    return BACKENDS[name]()


# --------------------------------------------------------------------------- agent


class Agent:
    def __init__(self, config_path: str, backend: Backend = None):
        self.config_path = config_path
        self.cfg = None
        self.cfg_mtime = None
        self.backend = backend
        self._fixed_backend = backend is not None
        self.state = {"processed": {}}
        self.health = None
        self.health_at = 0.0
        self.stop = threading.Event()
        self.reload()

    # -- config / state

    def reload(self):
        mtime = os.path.getmtime(self.config_path)
        if self.cfg is not None and mtime == self.cfg_mtime:
            return
        cfg = load_json(self.config_path)
        for k in ("server", "device_id", "device_token", "mac_key", "targets"):
            if k not in cfg:
                raise AgentError("config %s is missing %r; re-run enroll" % (self.config_path, k))
        changed = self.cfg is not None
        self.cfg, self.cfg_mtime = cfg, mtime
        if not self._fixed_backend:
            self.backend = get_backend(cfg.get("backend", "auto"))
        self.api = Api(cfg["server"], cfg["device_token"], cfg.get("ca_file"))
        state_path = self.state_path()
        if os.path.exists(state_path):
            try:
                self.state = load_json(state_path)
                self.state.setdefault("processed", {})
            except (ValueError, AgentError, OSError) as e:
                log.error("cannot read state file %s (%s); starting with empty state", state_path, e)
        if changed:
            log.info("config reloaded: mode=%s", self.mode())
            self.health = None

    def state_path(self):
        return self.cfg.get("state_file") or os.path.join(os.path.dirname(self.config_path), "state.json")

    def mode(self):
        return "dry-run" if self.cfg.get("dry_run", True) else "live"

    def remember(self, cid: str, status: str, detail: str):
        processed = self.state.setdefault("processed", {})
        processed[cid] = {"status": status, "detail": detail, "at": now_ms()}
        if len(processed) > 500:
            for old in sorted(processed, key=lambda k: processed[k].get("at", 0))[:-500]:
                del processed[old]
        try:
            save_json_atomic(self.state_path(), self.state)
        except OSError as e:
            # Never let a disk problem stop a wipe; the in-memory record still prevents repeats.
            log.error("cannot save state to %s: %s", self.state_path(), e)

    # -- reporting

    def refresh_health(self) -> dict:
        targets = list(self.cfg.get("targets") or [])
        try:
            rep = self.backend.preflight(targets)
            checks, warnings = list(rep.get("checks", [])), list(rep.get("warnings", []))
        except Exception as e:
            log.exception("preflight crashed")
            checks, warnings = [check("preflight", False, "crashed: %r" % e)], []
        if not is_admin():
            checks.insert(0, check("privileges", False, "agent is not running as root / Administrator"))
        if not IS_WINDOWS:
            try:
                if os.stat(self.config_path).st_mode & 0o077:
                    warnings.append("%s is readable by other users; run: chmod 600 %s"
                                    % (self.config_path, self.config_path))
            except OSError:
                pass
        if not self.cfg.get("power_off_after_wipe", True):
            warnings.append("Power-off after wipe is DISABLED (test setting). A real wipe must power off to "
                            "clear the key from memory. Turn it back on: set-power-off on")
        ready = bool(checks) and all(c["ok"] for c in checks)
        self.health = {
            "backend": self.backend.name,
            "mode": self.mode(),
            "ready": ready,
            "checks": checks,
            "warnings": warnings,
            "interval_seconds": self.interval(),
            "power_off_after_wipe": bool(self.cfg.get("power_off_after_wipe", True)),
            "checked_at": now_ms(),
            "agent_version": VERSION,
            "python": platform.python_version(),
        }
        self.health_at = time.time()
        return self.health

    def interval(self) -> int:
        try:
            return max(10, min(3600, int(self.cfg.get("interval_seconds", 60))))
        except (TypeError, ValueError):
            return 60

    def ack(self, cid: str, status: str, detail: str, timeout: float = 15) -> bool:
        try:
            self.api.post("/api/agent/ack", {"device_id": self.cfg["device_id"], "command_id": cid,
                                             "status": status, "detail": detail[:4000]}, timeout=timeout)
            return True
        except ApiError as e:
            log.warning("could not report %s for %s: %s (will retry on next check-in)", status, cid, e)
            return False

    def finish(self, cid, status, detail, timeout=15):
        self.remember(cid, status, detail)
        self.ack(cid, status, detail, timeout=timeout)

    # -- the check-in loop

    def checkin(self) -> list:
        if self.health is None or time.time() - self.health_at > HEALTH_EVERY_SECONDS:
            self.refresh_health()
        resp = self.api.post("/api/agent/checkin", {
            "device_id": self.cfg["device_id"],
            "agent_version": VERSION,
            "hostname": socket.gethostname(),
            "health": self.health,
        })
        cmds = resp.get("commands")
        return cmds if isinstance(cmds, list) else []

    def handle(self, c: dict):
        if not isinstance(c, dict):
            log.warning("ignoring malformed command %r", c)
            return
        cid = c.get("id")
        if not isinstance(cid, str) or not RE_ID.match(cid):
            log.warning("ignoring command with malformed id")
            return
        prev = self.state.get("processed", {}).get(cid)
        if prev and prev.get("status") != "executing":
            # Already handled (our earlier report was probably lost). Never run twice.
            self.ack(cid, prev["status"], prev.get("detail", ""))
            return
        ok, reason = verify_command(self.cfg, c)
        if not ok:
            log.warning("REJECTED command %s: %s", cid, reason)
            self.finish(cid, "rejected", reason)
            return
        if c["cmd"] == "ping":
            h = self.refresh_health()
            summary = "; ".join("%s: %s" % (x["name"], "ok" if x["ok"] else "FAIL " + x["detail"])
                                for x in h["checks"])
            self.finish(cid, "ok", "pong from %s: %s, %s. %s" % (
                socket.gethostname(), h["mode"].upper(), "ready" if h["ready"] else "NOT READY", summary))
            return
        self.execute_wipe(cid, c)

    def execute_wipe(self, cid: str, c: dict):
        """The only place a wipe happens. Reached only with a verified, signed wipe command."""
        targets = list(self.cfg.get("targets") or [])
        if self.cfg.get("dry_run", True):
            h = self.refresh_health()
            detail = ("DRY-RUN: nothing was erased. In live mode this laptop would:\n- "
                      + "\n- ".join(self.backend.plan(targets))
                      + "\nReadiness: %s" % ("ready" if h["ready"] else "NOT READY: " + "; ".join(
                          "%s: %s" % (x["name"], x["detail"]) for x in h["checks"] if not x["ok"])))
            log.warning("dry-run wipe %s handled; nothing erased", cid)
            self.finish(cid, "dryrun", detail)
            return
        live_since = int(self.cfg.get("live_since") or 0)
        if c["issued_at"] < live_since:
            self.finish(cid, "rejected", "signed before live mode was switched on here; possibly a replayed "
                                         "test command. Send a new wipe.")
            return

        log.critical("VERIFIED WIPE COMMAND %s: destroying key material on %s", cid, ", ".join(targets) or "-")
        self.remember(cid, "executing", "started")
        self.ack(cid, "executing", "destroying key material on %s" % (", ".join(targets) or "configured targets"),
                 timeout=6)
        try:
            results = self.backend.wipe(targets)
        except Exception as e:
            log.exception("wipe backend crashed")
            results = [{"target": "*", "ok": False, "detail": "backend crashed: %r" % e}]
        ok = bool(results) and all(r.get("ok") for r in results)
        power = bool(self.cfg.get("power_off_after_wipe", True))
        detail = "\n".join("%s: %s" % (r.get("target"), r.get("detail")) for r in results)
        detail += "\nPowering off now." if power else "\nPower-off is disabled in the config (test setting)."
        log.critical("wipe %s: %s", "COMPLETE" if ok else "INCOMPLETE", detail.replace("\n", " | "))
        self.finish(cid, "done" if ok else "failed", detail, timeout=8)
        if power:
            # Even after a partial failure: powering off is the next best protection.
            self.backend.power_off()

    def run_once(self):
        self.reload()
        for c in self.checkin():
            try:
                self.handle(c)
            except Exception:
                log.exception("error while handling a command")

    def run_forever(self):
        log.info("killswitch agent %s started: backend=%s mode=%s server=%s every %ss",
                 VERSION, self.backend.name, self.mode(), self.cfg["server"], self.interval())
        backoff = 5
        while not self.stop.is_set():
            try:
                self.run_once()
                backoff = 5
                delay = self.interval() * random.uniform(0.9, 1.1)
            except ApiError as e:
                if e.status == 401:
                    log.error("server does not know this laptop (%s): it was removed on the phone page or the "
                              "token is wrong. Re-enroll it. Still retrying; no action taken.", e)
                else:
                    log.warning("check-in failed: %s", e)
                delay = min(backoff, self.interval())
                backoff = min(backoff * 2, self.interval())
            except Exception:
                log.exception("unexpected error (no action taken)")
                delay = self.interval()
            self.stop.wait(delay)
        log.info("agent stopped")


# ----------------------------------------------------------------------------- CLI


def setup_logging(log_file=None, verbose=False):
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    h = logging.StreamHandler()
    h.setFormatter(fmt)
    root.addHandler(h)
    if log_file:
        try:
            os.makedirs(os.path.dirname(log_file), exist_ok=True)
            fh = logging.handlers.RotatingFileHandler(log_file, maxBytes=1_000_000, backupCount=3)
            fh.setFormatter(fmt)
            root.addHandler(fh)
        except OSError as e:
            log.warning("cannot write log file %s: %s", log_file, e)


def read_passphrase(from_stdin: bool) -> str:
    if from_stdin:
        p = sys.stdin.readline().rstrip("\r\n")
    else:
        print("\nChoose the WIPE PASSPHRASE. You will type it on your phone to sign a wipe.")
        print("  * Not your login password, and not the server's owner password.")
        print("  * At least %d characters; 5-6 random words is ideal (plain ASCII is safest)." % MIN_PASSPHRASE_CHARS)
        print("  * The server never learns it. If you forget it, you cannot send a wipe; re-enroll.\n")
        p = getpass.getpass("Wipe passphrase: ")
        if getpass.getpass("Repeat: ") != p:
            raise AgentError("passphrases do not match")
    if len(normalize_passphrase(p)) < MIN_PASSPHRASE_CHARS:
        raise AgentError("passphrase too short: use at least %d characters" % MIN_PASSPHRASE_CHARS)
    return p


def cmd_enroll(args):
    if os.path.exists(args.config) and not args.force:
        raise AgentError("%s already exists. Re-enrolling makes a new key (old signatures stop working); "
                         "pass --force if that is what you want." % args.config)
    if not is_admin():
        print("WARNING: not running as root / Administrator. The agent needs that to wipe.", file=sys.stderr)
    server = check_server_url(args.server)
    backend = get_backend(args.backend)
    targets = args.target or []
    if backend.needs_targets and not targets:
        raise AgentError("--target is required. Run `%s detect` to list candidates." % sys.argv[0])
    for t in targets:
        ok, detail = backend.validate_target(t)
        print("  %s %s: %s" % ("ok " if ok else "BAD", t, detail))
        if not ok:
            raise AgentError("target %s cannot be wiped: %s" % (t, detail))
    passphrase = read_passphrase(args.passphrase_stdin)
    device_id, salt = secrets.token_hex(16), secrets.token_hex(16)
    print("Deriving the signing key (PBKDF2-SHA256, %d rounds)..." % args.iterations)
    key = derive_key(passphrase, salt, args.iterations)
    resp = Api(server, ca_file=args.ca_file).post("/api/agent/enroll", {
        "code": args.code,
        "device_id": device_id,
        "name": args.name,
        "platform": backend.name,
        "hostname": socket.gethostname(),
        "agent_version": VERSION,
        "kdf": {"alg": "pbkdf2-sha256", "salt": salt, "iterations": args.iterations},
        "key_check": key_check_value(key, device_id),
    })
    token = resp.get("device_token")
    if not isinstance(token, str) or not RE_HEX64.match(token):
        raise AgentError("server did not return a device token")
    cfg = {
        "server": server,
        "name": args.name,
        "device_id": device_id,
        "device_token": token,
        "mac_key": key.hex(),
        "kdf": {"alg": "pbkdf2-sha256", "salt": salt, "iterations": args.iterations},
        "backend": backend.name,
        "targets": targets,
        "interval_seconds": args.interval,
        "dry_run": True,
        "live_since": None,
        "power_off_after_wipe": not args.no_power_off,
        "ca_file": args.ca_file,
        "enrolled_at": now_ms(),
    }
    cfg_default, state_default, _ = default_paths()
    state_file = args.state_file
    if not state_file and os.path.abspath(args.config) == os.path.abspath(cfg_default):
        state_file = state_default
    if state_file:
        cfg["state_file"] = state_file
    save_json_atomic(args.config, cfg)
    print("""
Enrolled "%s" as device %s. Config: %s (keep it private; it holds the signing key).

The agent starts in DRY-RUN mode: a wipe is only simulated and reported.
Next steps:
  1. Install and start the background service (see docs/03-agent-install.md).
  2. On the phone page: "Send test ping", then a test wipe (it will say DRY-RUN).
  3. Follow docs/05-safe-testing.md. Only then: %s set-mode live
""" % (args.name, device_id, args.config, sys.argv[0]))
    return 0


def print_health(h):
    print("backend: %s   mode: %s   ready: %s" % (h["backend"], h["mode"].upper(), "YES" if h["ready"] else "NO"))
    for c in h["checks"]:
        print("  [%s] %s: %s" % ("ok" if c["ok"] else "!!", c["name"], c["detail"]))
    for w in h["warnings"]:
        print("  [warn] %s" % w)


def cmd_check(args):
    agent = Agent(args.config)
    h = agent.refresh_health()
    print_health(h)
    try:
        agent.api.post("/api/agent/checkin", {"device_id": agent.cfg["device_id"], "agent_version": VERSION,
                                              "hostname": socket.gethostname(), "health": h})
        print("server: reachable, device token accepted (%s)" % agent.cfg["server"])
    except ApiError as e:
        print("server: PROBLEM: %s" % e)
        return 2
    return 0 if h["ready"] else 1


def cmd_detect(args):
    backend = get_backend(args.backend)
    found = backend.detect()
    if not found:
        print("No candidates found for backend %s." % backend.name)
    for f in found:
        print("  %-24s %s" % (f["target"], f["detail"]))
    return 0


def cmd_set_mode(args):
    cfg = load_json(args.config)
    if args.mode == "live":
        agent = Agent(args.config)
        h = agent.refresh_health()
        print_health(h)
        if not h["ready"] and not args.force:
            raise AgentError("not ready (see above). Fix it, or pass --force if you are sure.")
        if not args.yes:
            print("\nLIVE mode: a verified wipe command will DESTROY the encryption keys of: %s"
                  % (", ".join(cfg.get("targets") or []) or "(no extra volumes; power-off only)"))
            if input('Type LIVE to confirm: ').strip() != "LIVE":
                raise AgentError("aborted; still in dry-run mode")
        cfg["dry_run"] = False
        cfg["live_since"] = now_ms()
    else:
        cfg["dry_run"] = True
    save_json_atomic(args.config, cfg)
    print("Mode is now %s. The running agent picks this up at its next check-in."
          % ("LIVE" if not cfg["dry_run"] else "DRY-RUN"))
    return 0


def cmd_set_power_off(args):
    cfg = load_json(args.config)
    cfg["power_off_after_wipe"] = args.value == "on"
    save_json_atomic(args.config, cfg)
    print("power_off_after_wipe = %s" % cfg["power_off_after_wipe"])
    return 0


def cmd_run(args):
    agent = Agent(args.config)
    if args.once:
        agent.run_once()
        return 0
    try:
        import signal
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: agent.stop.set())
    except (ValueError, AttributeError):
        pass
    agent.run_forever()
    return 0


def main(argv=None):
    cfg_default, _, log_default = default_paths()
    p = argparse.ArgumentParser(prog="killswitch_agent.py", description=__doc__.split("\n\n")[0])
    p.add_argument("--config", default=cfg_default, help="config file (default: %(default)s)")
    p.add_argument("-v", "--verbose", action="store_true")
    common = argparse.ArgumentParser(add_help=False)  # lets --config also follow the subcommand
    common.add_argument("--config", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    _sub = p.add_subparsers(dest="command", required=True)

    class _Sub:
        @staticmethod
        def add_parser(name, **kw):
            return _sub.add_parser(name, parents=[common], **kw)
    sub = _Sub()

    e = sub.add_parser("enroll", help="register this laptop with your server (starts in dry-run mode)")
    e.add_argument("--server", required=True, help="https://your-killswitch.workers.dev")
    e.add_argument("--code", required=True, help="enrollment code from the phone page")
    e.add_argument("--name", required=True, help="name shown on the phone page; you type it to confirm a wipe")
    e.add_argument("--target", action="append", help="device to wipe: LUKS partition, drive letter, or APFS volume "
                                                     "(repeatable; see `detect`)")
    e.add_argument("--backend", default="auto", choices=["auto"] + sorted(BACKENDS))
    e.add_argument("--interval", type=int, default=60, help="seconds between check-ins (default 60)")
    e.add_argument("--iterations", type=int, default=KDF_ITERATIONS, help=argparse.SUPPRESS)
    e.add_argument("--ca-file", help="custom CA bundle for the server's TLS certificate")
    e.add_argument("--state-file", help="where to keep processed-command state (default: next to config)")
    e.add_argument("--no-power-off", action="store_true", help="TESTING ONLY: do not power off after a wipe")
    e.add_argument("--passphrase-stdin", action="store_true", help="read the wipe passphrase from stdin")
    e.add_argument("--force", action="store_true", help="overwrite an existing config (re-enroll)")
    e.set_defaults(func=cmd_enroll)

    d = sub.add_parser("detect", help="list encrypted volumes that could be targets")
    d.add_argument("--backend", default="auto", choices=["auto"] + sorted(BACKENDS))
    d.set_defaults(func=cmd_detect)

    c = sub.add_parser("check", help="readiness checks + server connectivity (exit 0 = ready)")
    c.set_defaults(func=cmd_check)

    m = sub.add_parser("set-mode", help="switch between dry-run and live")
    m.add_argument("mode", choices=["live", "dry-run"])
    m.add_argument("--yes", action="store_true", help="skip the typed confirmation")
    m.add_argument("--force", action="store_true", help="go live even if checks fail")
    m.set_defaults(func=cmd_set_mode)

    po = sub.add_parser("set-power-off", help="power off after a wipe (on by default; off only for dummy tests)")
    po.add_argument("value", choices=["on", "off"])
    po.set_defaults(func=cmd_set_power_off)

    r = sub.add_parser("run", help="run the check-in loop (what the background service runs)")
    r.add_argument("--once", action="store_true", help="check in once and exit")
    r.add_argument("--log-file", default=log_default)
    r.set_defaults(func=cmd_run)

    args = p.parse_args(argv)
    if args.command == "enroll" and not (1 <= len(args.name.strip()) <= 64):
        p.error("--name must be 1-64 characters")
    setup_logging(getattr(args, "log_file", None), args.verbose)
    try:
        return args.func(args)
    except AgentError as ex:
        print("error: %s" % ex, file=sys.stderr)
        return 1
    except ApiError as ex:
        print("server error: %s" % ex, file=sys.stderr)
        return 1
    except FileNotFoundError as ex:
        print("error: %s (run enroll first?)" % ex, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
