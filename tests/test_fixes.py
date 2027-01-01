"""Fix catalog tests with a fake command runner (no real system changes)."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegida_agent import fixes
from aegida_agent.actions import ActionEngine, ActionError


class FakeSH:
    """Maps a command prefix to output; records every call."""
    def __init__(self, responses=None, fail_on=None):
        self.responses = responses or {}
        self.fail_on = fail_on or []
        self.calls = []

    def __call__(self, cmd, timeout=120, check=True, env=None):
        line = " ".join(cmd)
        self.calls.append(line)
        for bad in self.fail_on:
            if line.startswith(bad):
                if check:
                    raise fixes.FixError(f"simulated failure: {line}")
                return ""
        for prefix, out in self.responses.items():
            if line.startswith(prefix):
                return out() if callable(out) else out
        return ""


class Base(unittest.TestCase):
    def setUp(self):
        self.orig = fixes.SH
        self.tmp = Path(tempfile.mkdtemp())
        self.eng = ActionEngine(self.tmp / "state")

    def tearDown(self):
        fixes.SH = self.orig


class MacFixes(Base):
    def test_firewall_apply_revert(self):
        state = {"on": False}

        def get():
            return "Firewall is enabled. (State = 1)" if state["on"] else "Firewall is disabled. (State = 0)"

        def set_on():
            state["on"] = True
            return ""
        fake = FakeSH({fixes.SOCKETFILTERFW + " --getglobalstate": get,
                       fixes.SOCKETFILTERFW + " --setglobalstate on": set_on,
                       fixes.SOCKETFILTERFW + " --setglobalstate off": lambda: state.update(on=False) or ""})
        fixes.SH = fake
        fx = fixes.FIXES["mac_firewall_on"]
        with mock.patch.object(fixes, "IS_MAC", True):
            p = fx.plan()
            self.assertEqual(p["params"], {"state": "on"})
            rec = self.eng.apply_fix("mac_firewall_on", p["params"])
            self.assertTrue(rec["verified"])
            self.eng.revert_fix(rec["rid"])
        self.assertFalse(state["on"])

    def test_auto_updates_revert_restores_unset_keys(self):
        vals = {"AutomaticCheckEnabled": "1"}

        def reader(key):
            return lambda: vals.get(key, "The domain/default pair does not exist")
        resp = {f"defaults read {fixes.SU_PLIST} {k}": reader(k) for k in fixes.SU_KEYS}
        fake = FakeSH(resp)
        fixes.SH = fake
        with mock.patch.object(fixes, "IS_MAC", True):
            p = fixes.FIXES["mac_auto_updates_on"].plan()
            self.assertEqual(set(p["params"]["keys"]), set(fixes.SU_KEYS) - {"AutomaticCheckEnabled"})
            rec = {"before": {}}
            fixes.FIXES["mac_auto_updates_on"].apply(p["params"], rec)
            self.assertTrue(all(v is None for v in rec["before"].values()))
            fixes.FIXES["mac_auto_updates_on"].revert(rec)
        deletes = [c for c in fake.calls if c.startswith("defaults delete")]
        self.assertEqual(len(deletes), 3, "keys that were unset before must be deleted, not set to false")

    def test_install_updates_tolerates_new_updates(self):
        fx = fixes.FIXES["mac_install_updates"]
        self.assertTrue(fx.params_match({"labels": ["A"]}, {"labels": ["A", "B"]}))
        self.assertFalse(fx.params_match({"labels": ["A", "C"]}, {"labels": ["A", "B"]}))
        self.assertFalse(fx.reversible)


class LinuxFixes(Base):
    def test_firewalld_configures_before_enabling(self):
        fake = FakeSH({"systemctl is-active firewalld": "inactive"})
        fixes.SH = fake
        fx = fixes.FIXES["linux_firewall_on"]
        with mock.patch.object(fixes, "IS_LINUX", True), \
                mock.patch.object(fixes, "which", lambda n: n in ("firewall-cmd", "firewall-offline-cmd")), \
                mock.patch.object(fixes, "_exposed_listeners", lambda: {"tcp": [22, 443, 5000], "udp": [41641]}), \
                mock.patch.object(fixes, "_iface_exists", lambda n: n == "tailscale0"):
            p = fx.plan()
            self.assertEqual(p["params"]["allow"], ["22/tcp", "443/tcp", "5000/tcp", "41641/udp"])
            self.assertEqual(p["params"]["trusted"], ["tailscale0"])
            fx.apply(p["params"], {"before": {}})
        enable_at = next(i for i, c in enumerate(fake.calls) if c.startswith("systemctl enable --now firewalld"))
        port_calls = [i for i, c in enumerate(fake.calls) if "--add-port=" in c]
        self.assertEqual(len(port_calls), 4)
        self.assertTrue(all(i < enable_at for i in port_calls), "ports must be opened BEFORE the firewall starts")
        self.assertTrue(any("--zone=trusted --add-interface=tailscale0" in c for c in fake.calls))

    def test_updates_count_may_change(self):
        fx = fixes.FIXES["linux_security_updates"]
        self.assertTrue(fx.params_match({"manager": "zypper", "count": 3}, {"manager": "zypper", "count": 5}))
        self.assertFalse(fx.params_match({"manager": "zypper", "count": 3}, {"manager": "dnf", "count": 3}))

    def test_zypper_patch_parsing(self):
        table = ("Repository | Name | Category | Severity | Interactive | Status | Since | Summary\n"
                 "-----------+------+----------+----------+-------------+--------+-------+--------\n"
                 "Update     | openSUSE-2026-1 | security | important | --- | needed | - | openssl\n"
                 "Update     | openSUSE-2026-2 | security | moderate  | --- | needed | - | curl\n"
                 "Update     | openSUSE-2026-3 | recommended | low   | --- | needed | - | docs\n"
                 "Update     | openSUSE-2026-4 | security | low       | --- | applied | - | old\n")
        fixes.SH = FakeSH({"zypper --non-interactive list-patches": table})
        with mock.patch.object(fixes, "IS_LINUX", True), \
                mock.patch.object(fixes, "which", lambda n: n == "zypper"):
            p = fixes.FIXES["linux_security_updates"].plan()
        self.assertEqual(p["params"], {"manager": "zypper", "count": 2})

    def test_file_perms_apply_revert(self):
        f = self.tmp / "shadow"
        f.write_text("x")
        os.chmod(f, 0o644)
        with mock.patch.object(fixes, "IS_LINUX", True), \
                mock.patch.object(fixes, "SENSITIVE_FILES", {str(f): 0o640}), \
                mock.patch("aegida_agent.fixes.Path.glob", lambda self, pat: iter(())):
            p = fixes.FIXES["linux_file_perms"].plan()
            self.assertEqual(p["params"], {"files": {str(f): "0o640"}})
            rec = self.eng.apply_fix("linux_file_perms", p["params"])
            self.assertEqual(f.stat().st_mode & 0o777, 0o640)
            self.assertTrue(rec["verified"])
            self.eng.revert_fix(rec["rid"])
        self.assertEqual(f.stat().st_mode & 0o777, 0o644)


class EngineSafety(Base):
    def test_failed_apply_rolls_back(self):
        calls = []

        class Boom(fixes.Fix):
            id, title, platform = "test_boom", "boom", "linux"

            def applicable(self):
                return True

            def plan(self):
                return {"params": {"x": 1}, "steps": [], "notes": []}

            def apply(self, params, rec):
                rec["before"] = {"x": 0}
                calls.append("apply")
                raise fixes.FixError("step 2 failed")

            def revert(self, rec):
                calls.append("revert")
        fixes.FIXES["test_boom"] = Boom()
        try:
            with self.assertRaises(ActionError) as cm:
                self.eng.apply_fix("test_boom", {"x": 1})
            self.assertIn("rolled back", str(cm.exception))
            self.assertEqual(calls, ["apply", "revert"])
            self.assertEqual(self.eng.list_fixes(), [], "failed fixes must not be recorded as applied")
        finally:
            del fixes.FIXES["test_boom"]

    def test_irreversible_fix_cannot_be_reverted(self):
        (self.eng.fdir / "aaaaaaaaaaaa.json").write_text(
            '{"rid":"aaaaaaaaaaaa","fix_id":"linux_security_updates","reversible":false,"title":"x"}')
        with self.assertRaises(ActionError):
            self.eng.revert_fix("aaaaaaaaaaaa")

    def test_bad_rid_rejected(self):
        with self.assertRaises(ActionError):
            self.eng.revert_fix("../../etc/passwd")


if __name__ == "__main__":
    unittest.main(verbosity=2)
