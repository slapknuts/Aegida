"""install-macos.sh run for real against stand-ins for the macOS commands, in a temp folder. Guards against a
past bug: source files readable only by their owner became root's, and the console (which runs as you)
couldn't read its own code, while the installer still said "Installed"."""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

STUBS = {
    "uname": "echo Darwin",
    "id": "echo 501",
    "dscl": 'echo "NFSHomeDirectory: $T/home"',
    "chown": ":",
    "sleep": ":",
    "rsync": 'for a in "$@"; do s=$d; d=$a; done; cp -a "$s." "$d"',
    "python3": 'case "$*" in "-m venv "*) mkdir -p "$3/bin"; printf "#!/bin/sh\\n" > "$3/bin/pip"; chmod 755 "$3/bin/pip";; esac',
    "launchctl": 'echo "$*" >> "$T/launchctl.log"; case "$1" in print) [ -e "$T/agent" ] && cat "$T/agent";; esac',
    # the console answers only if someone other than the files' owner can read every folder and file on the way
    "curl": 'P=$T/prefix; [ ! -e "$T/dead" ] && [ -z "$(find $P/aegida_console $P/aegida_agent $P/rules ! -perm -o=r)" ]'
            ' && [ -z "$(find $P -type d ! -perm -o=x)" ]',
}


class InstallMac(unittest.TestCase):
    def setUp(self):
        self.t = t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, t, True)
        for d in ("bin", "home/Library/Logs", "src", "daemons"):
            (t / d).mkdir(parents=True)
        (t / "home/Library/Logs/aegida-console.log").write_text("PermissionError: the reason\n")
        for d in ("aegida_agent", "aegida_console", "rules", "install"):
            shutil.copytree(ROOT / d, t / "src" / d, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(ROOT / "requirements.txt", t / "src")
        (t / "src/local.conf").write_text("TAILNET=x\n")
        for name, body in STUBS.items():
            f = t / "bin" / name
            f.write_text(f"#!/bin/bash\n{body}\n")
            f.chmod(0o755)
        script = t / "src/install/install-macos.sh"
        s = script.read_text()
        for a, b in (("/usr/local/aegida\"", f"{t}/prefix\""), ("/usr/local/bin/aegida-agent", f"{t}/aegida-agent"),
                     ("/Library/LaunchDaemons/${AGENT", f"{t}/daemons/${{AGENT"), ('"/Library/Application Support/', f'"{t}/state/'),
                     ("[[ $EUID -eq 0 ]]", "true")):
            self.assertIn(a, s)
            s = s.replace(a, b)
        script.write_text(s)
        for p in (t / "src").rglob("*"):
            p.chmod(0o700 if p.is_dir() else 0o600)
        (t / "src").chmod(0o700)

    def run_it(self):
        env = {**os.environ, "PATH": f"{self.t}/bin:{os.environ['PATH']}", "T": str(self.t), "SUDO_USER": "alice"}
        return subprocess.run(["bash", str(self.t / "src/install/install-macos.sh")], input="INSTALL\n", env=env,
                              capture_output=True, text=True, timeout=60, preexec_fn=lambda: os.umask(0o077))

    def test_owner_only_source_still_gives_a_working_console(self):
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("console answers", r.stdout)
        self.assertIn("Installed. Next steps", r.stdout)
        mode = lambda p: stat.S_IMODE((self.t / "prefix" / p).stat().st_mode)  # noqa: E731
        self.assertEqual(mode("aegida_console/server.py"), 0o644)
        self.assertEqual(mode("local.conf"), 0o600)

    def test_update_with_a_dead_console_fails_and_shows_why(self):
        self.assertEqual(self.run_it().returncode, 0)
        (self.t / "dead").touch()
        r = self.run_it()
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Installed. Next steps", r.stdout)
        self.assertIn("INSTALL FAILED", r.stderr)
        self.assertIn("PermissionError: the reason", r.stderr)

    def test_dead_agent_fails(self):
        (self.t / "agent").write_text("state = waiting\n")
        r = self.run_it()
        self.assertEqual(r.returncode, 1)
        self.assertIn("agent is NOT running", r.stdout)
        (self.t / "agent").write_text("state = running\n")
        self.assertEqual(self.run_it().returncode, 0)


if __name__ == "__main__":
    unittest.main()
