"""Sentinel -> Aegida migration: the installers' folder move, the old-name fallbacks, and quarantine after a move.
Everything runs in temp folders; no real install path is touched."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegida_agent import cli, util  # noqa: E402
from aegida_agent.actions import ActionEngine  # noqa: E402

LIB = ROOT / "install" / "lib-migrate.sh"


def move_dir(old: Path, new: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", f'. "{LIB}"; move_dir "$1" "$2"', "x", str(old), str(new)],
                          capture_output=True, text=True)


class MoveDir(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)

    def _old(self):
        old = self.t / "var/lib/sentinel"
        (old / "quarantine/abc").mkdir(parents=True)
        (old / "agent.json").write_text('{"agent_id": "a1"}')
        os.chmod(old, 0o700)
        return old

    def test_moves_contents_and_mode(self):
        old, new = self._old(), self.t / "var/lib/aegida"
        r = move_dir(old, new)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(old.exists())
        self.assertEqual((new / "agent.json").read_text(), '{"agent_id": "a1"}')
        self.assertTrue((new / "quarantine/abc").is_dir())
        self.assertEqual(new.stat().st_mode & 0o777, 0o700)

    def test_nothing_to_move(self):
        r = move_dir(self.t / "missing", self.t / "new")
        self.assertEqual(r.returncode, 0)
        self.assertFalse((self.t / "new").exists())

    def test_replaces_an_empty_new_folder(self):
        old, new = self._old(), self.t / "var/lib/aegida"
        new.mkdir(parents=True)
        self.assertEqual(move_dir(old, new).returncode, 0)
        self.assertTrue((new / "agent.json").exists())

    def test_refuses_to_merge(self):
        old, new = self._old(), self.t / "var/lib/aegida"
        new.mkdir(parents=True)
        (new / "agent.json").write_text('{"agent_id": "other"}')
        r = move_dir(old, new)
        self.assertEqual(r.returncode, 1)
        self.assertIn("both", r.stderr)
        self.assertEqual((new / "agent.json").read_text(), '{"agent_id": "other"}')
        self.assertTrue((old / "agent.json").exists())

    def test_refuses_symlink(self):
        real = self._old()
        link = self.t / "link"
        link.symlink_to(real)
        self.assertEqual(move_dir(link, self.t / "new").returncode, 1)
        self.assertTrue(real.exists())

    def test_installer_scripts_parse(self):
        for s in ("install/install-macos.sh", "install/install-linux.sh", "demo/server-demo.sh"):
            r = subprocess.run(["bash", "-n", str(ROOT / s)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{s}: {r.stderr}")

    def test_linux_service_allows_selinux_transitions(self):
        unit = (ROOT / "install/install-linux.sh").read_text()
        self.assertNotRegex(unit, r"(?m)^NoNewPrivileges=")   # broke package updates under enforcing SELinux


class Fallbacks(unittest.TestCase):
    def test_env_prefers_new_name(self):
        with mock.patch.dict(os.environ, {"AEGIDA_X": "new", "SENTINEL_X": "old"}):
            self.assertEqual(util.env("X"), "new")

    def test_env_falls_back_to_old_name(self):
        with mock.patch.dict(os.environ, {"SENTINEL_X": "old"}, clear=False):
            os.environ.pop("AEGIDA_X", None)
            self.assertEqual(util.env("X"), "old")
            self.assertEqual(util.env("NOPE_NOT_SET", "d"), "d")

    def test_user_state_dir_uses_unmigrated_old_folder(self):
        home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, home, True)
        env = {k: v for k, v in os.environ.items() if not k.endswith("_STATE")}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(Path, "home", return_value=home), \
                mock.patch.object(os, "geteuid", return_value=501):
            self.assertEqual(cli.state_dir(), home / ".aegida")          # fresh: the new name
            (home / ".sentinel").mkdir()
            (home / ".sentinel/agent.json").write_text("{}")
            self.assertEqual(cli.state_dir(), home / ".sentinel")        # old enrolled state, not moved yet
            (home / ".aegida").mkdir()
            self.assertEqual(cli.state_dir(), home / ".aegida")          # once the new one exists, it wins

    def test_forced_state_wins(self):
        with mock.patch.dict(os.environ, {"AEGIDA_STATE": "/tmp/forced"}):
            self.assertEqual(cli.state_dir(), Path("/tmp/forced"))


class QuarantineAfterMove(unittest.TestCase):
    def test_restore_after_state_folder_moved(self):
        t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, t, True)
        victim = t / "home/Downloads/evil.bin"
        victim.parent.mkdir(parents=True)
        victim.write_bytes(b"payload")
        old_state, new_state = t / "sentinel-state", t / "aegida-state"
        m = ActionEngine(old_state).quarantine_file(str(victim), None)
        self.assertIn("sentinel-state", m["stored_as"])
        old_state.rename(new_state)                                       # what the installer's move_dir does
        ActionEngine(new_state).restore(m["qid"])
        self.assertEqual(victim.read_bytes(), b"payload")


if __name__ == "__main__":
    unittest.main()
