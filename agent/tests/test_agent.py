"""Unit tests for the Killswitch agent.  Run:  python3 -m unittest discover -s agent/tests -v

The LUKS tests use a dummy LUKS container in a temp file (needs `cryptsetup`, no root,
no real disks). Everything else uses fakes, so nothing here can touch your machine.
"""

import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import killswitch_agent as ks  # noqa: E402

PASS = "correct horse battery staple wipe"


class FakeApi:
    def __init__(self, commands=None, fail=None):
        self.commands = commands or []
        self.fail = fail
        self.calls = []

    def post(self, path, payload, timeout=20):
        self.calls.append((path, payload))
        if self.fail:
            raise self.fail
        if path == "/api/agent/checkin":
            return {"ok": True, "commands": self.commands}
        return {"ok": True, "updated": 1}

    def acks(self):
        return [(p["command_id"], p["status"]) for path, p in self.calls if path == "/api/agent/ack"]


class FakeBackend(ks.Backend):
    name = "fake"

    def __init__(self, wipe_raises=False):
        self.wiped = []
        self.powered_off = 0
        self.wipe_raises = wipe_raises

    def validate_target(self, t):
        return True, "fake ok"

    def preflight(self, targets):
        return {"checks": [ks.check(t, True, "fake ok") for t in targets], "warnings": []}

    def plan(self, targets):
        return ["erase %s" % t for t in targets]

    def wipe(self, targets):
        if self.wipe_raises:
            raise RuntimeError("boom")
        self.wiped.append(list(targets))
        return [{"target": t, "ok": True, "detail": "erased"} for t in targets]

    def power_off(self):
        self.powered_off += 1


def make_config(tmp, **over):
    salt = "11" * 16
    key = ks.derive_key(PASS, salt, 1000)
    cfg = {
        "server": "https://ks.example", "name": "Test", "device_id": "ab" * 16, "device_token": "cd" * 32,
        "mac_key": key.hex(), "kdf": {"alg": "pbkdf2-sha256", "salt": salt, "iterations": 1000},
        "backend": "fake", "targets": ["/dev/fake1"], "interval_seconds": 60, "dry_run": True,
        "live_since": None, "power_off_after_wipe": True, "state_file": os.path.join(tmp, "state.json"),
    }
    cfg.update(over)
    path = os.path.join(tmp, "agent.json")
    ks.save_json_atomic(path, cfg)
    return path, key


def signed(key, device_id, cid, cmd, issued_at):
    return {"id": cid, "cmd": cmd, "issued_at": issued_at,
            "mac": ks.hmac_hex(key, ks.command_message(device_id, cid, cmd, issued_at))}


class CryptoTests(unittest.TestCase):
    def test_normalize_passphrase(self):
        self.assertEqual(ks.normalize_passphrase("  a \t b\n\nc  "), "a b c")
        self.assertEqual(ks.normalize_passphrase("ｆｕｌｌｗｉｄｔｈ"), "fullwidth")  # NFKC
        self.assertEqual(ks.normalize_passphrase("caf\u0065\u0301"), "caf\u00e9")

    def test_pbkdf2_known_answer(self):
        # RFC 7914 section 11 PBKDF2-HMAC-SHA256 test vector (first 32 bytes).
        self.assertEqual(ks.derive_key("passwd", b"salt".hex(), 1).hex(),
                         "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc")

    def test_command_message_is_stable(self):
        self.assertEqual(ks.command_message("d" * 32, "c" * 32, "wipe", 1700000000000),
                         "ks1|cmd|%s|%s|wipe|1700000000000" % ("d" * 32, "c" * 32))

    def test_verify_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, key = make_config(tmp)
            cfg = ks.load_json(path)
            good = signed(key, cfg["device_id"], "0" * 32, "wipe", 123)
            self.assertEqual(ks.verify_command(cfg, good), (True, ""))
            for change in ({"cmd": "ping"}, {"issued_at": 124}, {"id": "1" * 32}):
                self.assertFalse(ks.verify_command(cfg, dict(good, **change))[0], change)
            other_device = signed(key, "ef" * 16, "0" * 32, "wipe", 123)
            self.assertFalse(ks.verify_command(cfg, other_device)[0])
            wrong_key = signed(ks.derive_key("not the passphrase at all!", "11" * 16, 1000),
                               cfg["device_id"], "0" * 32, "wipe", 123)
            self.assertFalse(ks.verify_command(cfg, wrong_key)[0])
            for bad in ({"cmd": "rm -rf"}, {"issued_at": "123"}, {"issued_at": True}, {"mac": "x"}, {"id": "../.."}):
                self.assertFalse(ks.verify_command(cfg, dict(good, **bad))[0], bad)


class AgentFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def agent(self, commands=None, fail=None, backend=None, **cfg):
        path, key = make_config(self.tmp, **cfg)
        a = ks.Agent(path, backend=backend or FakeBackend())
        a.api = FakeApi(commands, fail)
        return a, key

    def cmd(self, key, cmd="wipe", cid="0" * 32, issued_at=None):
        return signed(key, "ab" * 16, cid, cmd, issued_at if issued_at is not None else ks.now_ms())

    def test_no_command_no_wipe(self):
        a, _ = self.agent(commands=[], dry_run=False, live_since=0)
        for _ in range(3):
            a.run_once()
        self.assertEqual(a.backend.wiped, [])
        self.assertEqual(a.backend.powered_off, 0)

    def test_server_down_never_wipes(self):
        a, _ = self.agent(fail=ks.ApiError(0, "cannot reach server"), dry_run=False, live_since=0)
        for _ in range(3):
            with self.assertRaises(ks.ApiError):
                a.run_once()
        self.assertEqual(a.backend.wiped, [])
        self.assertEqual(a.backend.powered_off, 0)

    def test_garbage_from_server_never_wipes(self):
        a, _ = self.agent(dry_run=False, live_since=0)
        for junk in ([None, 1, "wipe", {"cmd": "wipe"}, {"id": "0" * 32, "cmd": "wipe"}],):
            a.api.commands = junk
            a.run_once()
        self.assertEqual(a.backend.wiped, [])

    def test_ping(self):
        a, key = self.agent()
        a.api.commands = [self.cmd(key, "ping")]
        a.run_once()
        self.assertEqual(a.api.acks(), [("0" * 32, "ok")])
        self.assertEqual(a.backend.wiped, [])

    def test_bad_signature_rejected(self):
        a, key = self.agent(dry_run=False, live_since=0)
        c = self.cmd(key)
        c["mac"] = "0" * 64
        a.api.commands = [c]
        a.run_once()
        self.assertEqual(a.api.acks(), [("0" * 32, "rejected")])
        self.assertEqual(a.backend.wiped, [])
        self.assertEqual(a.backend.powered_off, 0)

    def test_dry_run_simulates_only(self):
        a, key = self.agent(dry_run=True)
        a.api.commands = [self.cmd(key)]
        a.run_once()
        self.assertEqual(a.backend.wiped, [])
        self.assertEqual(a.backend.powered_off, 0)
        self.assertEqual(a.api.acks(), [("0" * 32, "dryrun")])
        detail = [p["detail"] for path, p in a.api.calls if path == "/api/agent/ack"][0]
        self.assertIn("DRY-RUN", detail)
        self.assertIn("erase /dev/fake1", detail)

    def test_missing_dry_run_key_defaults_to_dry_run(self):
        a, key = self.agent()
        del a.cfg["dry_run"]
        a.api.commands = [self.cmd(key)]
        a.run_once()
        self.assertEqual(a.backend.wiped, [])

    def test_live_wipe(self):
        a, key = self.agent(dry_run=False, live_since=0)
        a.api.commands = [self.cmd(key)]
        a.run_once()
        self.assertEqual(a.backend.wiped, [["/dev/fake1"]])
        self.assertEqual(a.backend.powered_off, 1)
        self.assertEqual(a.api.acks(), [("0" * 32, "executing"), ("0" * 32, "done")])

    def test_live_wipe_without_power_off(self):
        a, key = self.agent(dry_run=False, live_since=0, power_off_after_wipe=False)
        a.api.commands = [self.cmd(key)]
        a.run_once()
        self.assertEqual(a.backend.wiped, [["/dev/fake1"]])
        self.assertEqual(a.backend.powered_off, 0)

    def test_old_signature_from_dry_run_days_is_rejected_after_going_live(self):
        now = ks.now_ms()
        a, key = self.agent(dry_run=False, live_since=now)
        a.api.commands = [self.cmd(key, issued_at=now - 3600 * 1000)]
        a.run_once()
        self.assertEqual(a.backend.wiped, [])
        self.assertEqual(a.api.acks(), [("0" * 32, "rejected")])

    def test_replay_is_not_executed_twice(self):
        a, key = self.agent(dry_run=False, live_since=0, power_off_after_wipe=False)
        a.api.commands = [self.cmd(key)]
        a.run_once()
        a.run_once()  # server re-sends (e.g. our "done" report was lost)
        self.assertEqual(len(a.backend.wiped), 1)
        self.assertEqual(a.api.acks()[-1], ("0" * 32, "done"))
        # ...and the memory survives a restart.
        b = ks.Agent(a.config_path, backend=a.backend)
        b.api = FakeApi([self.cmd(key)])
        b.run_once()
        self.assertEqual(len(a.backend.wiped), 1)

    def test_interrupted_wipe_is_retried(self):
        a, key = self.agent(dry_run=False, live_since=0, power_off_after_wipe=False)
        a.remember("0" * 32, "executing", "started")  # crashed mid-wipe last time
        a.api.commands = [self.cmd(key)]
        a.run_once()
        self.assertEqual(len(a.backend.wiped), 1)

    def test_backend_crash_reports_failure_and_still_powers_off(self):
        a, key = self.agent(dry_run=False, live_since=0, backend=FakeBackend(wipe_raises=True))
        a.api.commands = [self.cmd(key)]
        a.run_once()
        self.assertEqual(a.api.acks()[-1], ("0" * 32, "failed"))
        self.assertEqual(a.backend.powered_off, 1)

    def test_unwritable_state_does_not_block_wipe(self):
        a, key = self.agent(dry_run=False, live_since=0, power_off_after_wipe=False,
                            state_file="/proc/definitely/not/writable/state.json")
        a.api.commands = [self.cmd(key)]
        a.run_once()
        self.assertEqual(len(a.backend.wiped), 1)

    def test_ack_failure_does_not_block_wipe(self):
        a, key = self.agent(dry_run=False, live_since=0, power_off_after_wipe=False)
        cmds = [self.cmd(key)]

        class FlakyAcks(FakeApi):
            def post(self, path, payload, timeout=20):
                if path == "/api/agent/ack":
                    raise ks.ApiError(0, "network down")
                return super().post(path, payload, timeout)
        a.api = FlakyAcks(cmds)
        a.run_once()
        self.assertEqual(len(a.backend.wiped), 1)

    def test_health_report(self):
        a, _ = self.agent()
        h = a.refresh_health()
        self.assertEqual(h["mode"], "dry-run")
        self.assertEqual(h["backend"], "fake")
        self.assertIn("interval_seconds", h)

    def test_config_reload_switches_mode(self):
        a, key = self.agent(dry_run=True, power_off_after_wipe=False)
        cfg = ks.load_json(a.config_path)
        cfg.update(dry_run=False, live_since=0)
        ks.save_json_atomic(a.config_path, cfg)
        os.utime(a.config_path, (1, 1))  # force a different mtime
        api = a.api
        a.reload()
        a.api = api
        a.api.commands = [self.cmd(key)]
        a.run_once()
        self.assertEqual(len(a.backend.wiped), 1)


class UrlTests(unittest.TestCase):
    def test_https_required(self):
        self.assertEqual(ks.check_server_url("https://a.example/"), "https://a.example")
        self.assertEqual(ks.check_server_url("http://127.0.0.1:8787"), "http://127.0.0.1:8787")
        for bad in ("http://a.example", "ftp://x", "a.example", "https://"):
            with self.assertRaises(ks.AgentError):
                ks.check_server_url(bad)


@unittest.skipUnless(shutil.which("cryptsetup"), "cryptsetup not installed")
class LuksBackendTests(unittest.TestCase):
    """Real cryptsetup against a dummy LUKS container file. No root, no real disks."""

    def make(self, luks_type):
        fd, path = tempfile.mkstemp(suffix=".img")
        os.close(fd)
        self.addCleanup(os.unlink, path)
        os.truncate(path, 32 * 1024 * 1024)
        subprocess.run(["cryptsetup", "luksFormat", "--type", luks_type, "--pbkdf-force-iterations", "1000",
                        "--pbkdf", "pbkdf2", "-q", path, "--key-file", "-"], input=b"dummy secret", check=True)
        subprocess.run(["cryptsetup", "luksAddKey", "--pbkdf-force-iterations", "1000", "--pbkdf", "pbkdf2",
                        path, "--key-file", "-", "--new-keyfile", "/dev/stdin"], input=b"dummy secret",
                       check=False, capture_output=True)
        return path

    def opens(self, path):
        return subprocess.run(["cryptsetup", "open", "--test-passphrase", path, "--key-file", "-"],
                              input=b"dummy secret", capture_output=True).returncode == 0

    def check_erase(self, luks_type):
        b = ks.LinuxLuksBackend()
        path = self.make(luks_type)
        ok, detail = b.validate_target(path)
        self.assertTrue(ok, detail)
        self.assertTrue(self.opens(path))
        res = b.wipe([path])
        self.assertTrue(res[0]["ok"], res)
        self.assertIn("0 keyslot(s) remain", res[0]["detail"])
        self.assertFalse(self.opens(path), "passphrase must no longer open the container")
        ok, detail = b.validate_target(path)
        self.assertFalse(ok)
        self.assertIn("already erased", detail)

    def test_erase_luks2(self):
        self.check_erase("luks2")

    def test_erase_luks1(self):
        self.check_erase("luks1")

    def test_not_luks_and_missing(self):
        b = ks.LinuxLuksBackend()
        fd, path = tempfile.mkstemp()
        os.close(fd)
        self.addCleanup(os.unlink, path)
        self.assertFalse(b.validate_target(path)[0])
        self.assertFalse(b.validate_target("/nonexistent/disk")[0])
        res = b.wipe(["/nonexistent/disk"])
        self.assertFalse(res[0]["ok"])

    def test_wipe_keeps_going_after_a_bad_target(self):
        b = ks.LinuxLuksBackend()
        good = self.make("luks2")
        res = b.wipe(["/nonexistent/disk", good])
        self.assertFalse(res[0]["ok"])
        self.assertTrue(res[1]["ok"])
        self.assertFalse(self.opens(good))


class WindowsBackendTests(unittest.TestCase):
    """Parsing and decision logic only (the PowerShell itself must be tested on Windows)."""

    def backend_with(self, result):
        b = ks.WindowsBitLockerBackend()
        out = json.dumps({"ok": True, "result": result})
        return b, mock.patch.object(ks, "run", return_value=(0, "noise\n" + out + "\n", ""))

    def test_fully_encrypted_tpm_only(self):
        st = {"drive": "C:", "volumeType": 0, "protection": 1, "conversion": 1, "percent": 100,
              "protectors": [{"id": "{A}", "type": 1}, {"id": "{B}", "type": 3}]}
        b, patch = self.backend_with(st)
        with patch:
            ok, detail = b.validate_target("C:")
            rep = b.preflight(["C:"])
        self.assertTrue(ok, detail)
        self.assertIn("TPM", detail)
        self.assertTrue(any("pre-boot PIN" in w for w in rep["warnings"]))

    def test_suspended_and_partial(self):
        st = {"drive": "C:", "volumeType": 0, "protection": 0, "conversion": 1, "protectors": {"id": "{A}", "type": 4}}
        b, patch = self.backend_with(st)
        with patch:
            rep = b.preflight(["C:"])
        self.assertTrue(rep["checks"][0]["ok"])
        self.assertTrue(any("SUSPENDED" in w for w in rep["warnings"]))
        st = {"drive": "C:", "volumeType": 0, "protection": 1, "conversion": 2, "percent": 40.0, "protectors": []}
        b, patch = self.backend_with(st)
        with patch:
            ok, detail = b.validate_target("C:")
        self.assertFalse(ok)
        self.assertIn("40%", detail)

    def test_wipe_result(self):
        b, patch = self.backend_with({"ok": True, "steps": ["a", "b"], "onlyDiscardedProtector": True})
        with patch:
            res = b.wipe(["c:"])
        self.assertTrue(res[0]["ok"])

    def test_powershell_error_surfaces(self):
        b = ks.WindowsBitLockerBackend()
        out = json.dumps({"ok": False, "error": "Access denied"})
        with mock.patch.object(ks, "run", return_value=(0, out, "")):
            res = b.wipe(["C:"])
        self.assertFalse(res[0]["ok"])
        self.assertIn("Access denied", res[0]["detail"])

    def test_rejects_non_drive_letters(self):
        b = ks.WindowsBitLockerBackend()
        for bad in ("C:\\", "C:'; Remove-Item", "\\\\?\\Volume{x}"):
            self.assertFalse(b.validate_target(bad)[0])

    def test_script_is_encoded_utf16(self):
        b = ks.WindowsBitLockerBackend()
        with mock.patch.object(ks, "run", return_value=(0, '{"ok":true,"result":null}', "")) as r:
            b.status("C:")
        argv = r.call_args[0][0]
        import base64
        script = base64.b64decode(argv[argv.index("-EncodedCommand") + 1]).decode("utf-16-le")
        self.assertIn("KS-Status 'C:'", script)
        self.assertNotIn("GetKeyProtectorNumericalPassword", script, "must never read back recovery passwords")


class MacBackendTests(unittest.TestCase):
    def fake_run(self, volumes, mount=""):
        listing = plistlib.dumps({"Containers": [{"Volumes": volumes}]}).decode()
        info = plistlib.dumps({"MountPoint": mount}).decode()

        def run(cmd, timeout=60):
            if cmd[1:3] == ["apfs", "list"]:
                return 0, listing, ""
            if cmd[1:3] == ["info", "-plist"]:
                return 0, info, ""
            if cmd[0] == "/usr/bin/fdesetup":
                return 0, "FileVault is On.\n", ""
            return 0, "", ""
        return mock.patch.object(ks, "run", side_effect=run)

    def test_refuses_system_volumes_and_unencrypted(self):
        b = ks.MacBackend()
        vols = [{"DeviceIdentifier": "disk3s1", "Roles": ["System"], "FileVault": True},
                {"DeviceIdentifier": "disk3s5", "Roles": ["Data"], "FileVault": True},
                {"DeviceIdentifier": "disk3s7", "Roles": [], "FileVault": False, "Encryption": False},
                {"DeviceIdentifier": "disk3s8", "Roles": [], "FileVault": True, "Name": "Secret"}]
        with self.fake_run(vols, mount="/Volumes/Secret"):
            self.assertFalse(b.validate_target("disk3s1")[0])
            self.assertFalse(b.validate_target("disk3s5")[0])
            self.assertFalse(b.validate_target("disk3s7")[0])
            self.assertFalse(b.validate_target("disk9s9")[0])
            self.assertTrue(b.validate_target("/dev/disk3s8")[0])
            rep = b.preflight(["disk3s8"])
        self.assertTrue(all(c["ok"] for c in rep["checks"]))
        self.assertTrue(any("Find My" in w for w in rep["warnings"]))

    def test_refuses_volume_mounted_at_root(self):
        b = ks.MacBackend()
        with self.fake_run([{"DeviceIdentifier": "disk3s8", "Roles": [], "FileVault": True}], mount="/"):
            self.assertFalse(b.validate_target("disk3s8")[0])


if __name__ == "__main__":
    unittest.main()
