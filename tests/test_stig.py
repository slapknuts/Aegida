"""STIG module: what may be applied, recording and undoing, and the console's one-at-a-time rule. No real system changes:
/etc is a temp folder and the rule scripts are fakes."""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegida_agent import fixes, stig
from aegida_agent.actions import ActionEngine, ActionError
from aegida_console.db import DB
from aegida_console import server


class Content(unittest.TestCase):
    def test_every_rule_is_sorted_and_risky_ones_stay_by_hand(self):
        with mock.patch.object(fixes, "_key_holders", lambda: (["alex"], False)):
            can = {(p, r) for p in ("macos27", "opensuse16") for r, v in stig.content(p)["rules"].items()
                   if stig.by_hand(p, r, v) is None}
        self.assertGreater(len(can), 200)
        for p, r in can:
            rule = stig.content(p)["rules"][r]
            self.assertTrue(rule["fix"])
            self.assertNotIn("$ODV", rule["fix"])
            for bad in ("pam.d", "grub", "mount ", "firewall-cmd", "zypper"):
                self.assertNotIn(bad, stig._no_comments(rule["fix"]), r)
        for r in ("sysctl_net_ipv4_ip_forward", "sysctl_net_ipv4_conf_all_forwarding", "sysctl_net_ipv6_conf_all_forwarding",
                  "sysctl_net_ipv4_conf_all_rp_filter", "service_firewalld_enabled", "service_usbguard_enabled",
                  "mount_option_tmp_noexec", "use_pam_wheel_for_su", "networkmanager_dns_mode", "service_sssd_enabled",
                  "configure_crypto_policy", "audit_rules_immutable"):
            self.assertIn(r, stig.content("opensuse16")["rules"])
            self.assertNotIn(("opensuse16", r), can)
        for r in ("auth_pam_sudo_smartcard_enforce", "auth_smartcard_enforce", "os_sshd_fips_compliant", "os_root_disable"):
            self.assertIn(r, stig.content("macos27")["rules"])
            self.assertNotIn(("macos27", r), can)

    def test_no_key_no_ssh_lockout(self):
        for p, r in (("opensuse16", "sshd_disable_root_login"), ("macos27", "auth_ssh_password_authentication_disable")):
            with mock.patch.object(fixes, "_key_holders", lambda: ([], True)):
                self.assertIn("SSH key", stig.by_hand(p, r, stig.content(p)["rules"][r]))


class Apply(unittest.TestCase):
    RULE = "sshd_print_last_log"

    def setUp(self):
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp()))
        self.etc, self.state = self.tmp / "etc", self.tmp / "state"
        (self.etc / "ssh").mkdir(parents=True)
        self.state.mkdir()
        (self.etc / "ssh/conf").write_text("old\n")
        os.chmod(self.etc / "ssh/conf", 0o640)
        (self.etc / "gone").write_text("keep me\n")
        os.symlink("conf", self.etc / "ssh/link")
        self.script = (f"echo new > {self.etc}/ssh/conf; chmod 600 {self.etc}/ssh/conf; rm {self.etc}/gone {self.etc}/ssh/link; "
                       f"mkdir {self.etc}/d; echo x > {self.etc}/d/made")
        rules = {"rules": {self.RULE: {"title": "T", "ref": "", "severity": "medium", "fix": self.script, "why": "w"}}}
        self.want = "new"
        self.p = [mock.patch.object(stig, "ETC", self.etc), mock.patch.object(stig, "IS_MAC", False),
                  mock.patch.object(stig, "IS_LINUX", True),
                  mock.patch.object(stig, "profile", lambda: {"id": "opensuse16", "label": "L", "official": False, "source": "s"}),
                  mock.patch.object(stig, "content", lambda pid: rules), mock.patch.object(stig, "_mode_roots", lambda r: []),
                  mock.patch.object(stig, "which", lambda n: False),
                  mock.patch.object(stig, "evaluate", lambda s, p, only=None: {
                      self.RULE: "pass" if (self.etc / "ssh/conf").read_text().strip() == self.want else "fail"})]
        for p in self.p:
            p.start()
            self.addCleanup(p.stop)
        self.eng = ActionEngine(self.state)
        self.old = stig._snapshot(None)

    def params(self):
        return stig.fix_for(self.RULE, self.state).plan()["params"]

    def undo_dirs(self):
        d = self.state / "stig-undo"
        return list(d.iterdir()) if d.exists() else []

    def test_apply_then_revert_restores_everything(self):
        rec = self.eng.apply_fix("stig:" + self.RULE, self.params())
        self.assertTrue(rec["verified"])
        self.assertNotIn("keep me", json.dumps(rec))               # contents never leave the machine
        d = self.undo_dirs()[0]
        self.assertEqual(d.stat().st_mode & 0o777, 0o700)
        self.assertEqual(len(list(d.iterdir())), 2)                # only the changed files are kept
        self.eng.revert_fix(rec["rid"])
        self.assertEqual(stig._snapshot(None), self.old)
        self.assertFalse((self.etc / "d").exists())
        self.assertEqual(self.undo_dirs(), [])

    def test_rule_still_failing_is_rolled_back(self):
        p = self.params()
        self.want = "never"
        with self.assertRaisesRegex(ActionError, "still doesn't pass.*rolled back"):
            self.eng.apply_fix("stig:" + self.RULE, p)
        self.assertEqual(stig._snapshot(None), self.old)

    def test_revert_refuses_when_changed_since(self):
        rec = self.eng.apply_fix("stig:" + self.RULE, self.params())
        (self.etc / "ssh/conf").write_text("mine\n")
        with self.assertRaisesRegex(ActionError, "changed again since"):
            self.eng.revert_fix(rec["rid"])
        self.assertEqual((self.etc / "ssh/conf").read_text(), "mine\n")
        self.assertFalse((self.etc / "gone").exists())             # refused before touching anything

    def test_only_the_script_you_saw(self):
        with self.assertRaisesRegex(ActionError, "changed since you approved"):
            self.eng.apply_fix("stig:" + self.RULE, {"rule": self.RULE, "script_sha256": "0" * 64})
        with self.assertRaisesRegex(ActionError, "unknown fix"):
            self.eng.apply_fix("stig:../../x", {})
        self.assertEqual(stig._snapshot(None), self.old)


class Console(unittest.TestCase):
    def test_never_automatic(self):
        db = DB(Path(tempfile.mkdtemp()) / "c.db")
        act = {"type": "apply_fix", "target": "stig:x", "extra": {"risk": "low", "reversible": True, "params": {}}}
        db.ingest("a", {"meta": {"categories": ["stig"]}, "findings": [{
            "id": "f1", "category": "stig", "key": "x", "title": "X", "severity": "low", "confidence": "confirmed", "action": act}]})
        self.assertEqual(server.autofix_candidates(db), {})
        db.set_setting("autofix_ids", ["stig:x"])                  # even if it got into the settings somehow

        class App:
            pass
        App.db = db
        App.queue_command = lambda *a, **k: self.fail("queued a STIG rule without approval")
        self.assertEqual(server.run_autofix(App, "a"), [])


if __name__ == "__main__":
    unittest.main()
