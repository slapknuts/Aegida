"""Shell detection: pattern tests plus a live socket-bound shell on Linux."""
import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from aegida_agent.collectors import shells  # noqa: E402

# The attack samples live base64-encoded in tests/data/shell_samples.b64 and are decoded only in memory,
# so antivirus doesn't quarantine this file (or its compiled .pyc) for containing reverse-shell one-liners.
SAMPLES = json.loads(base64.b64decode((Path(__file__).parent / "data" / "shell_samples.b64").read_text().replace("\n", "")))


class OneLiners(unittest.TestCase):
    BAD = SAMPLES["oneliner_bad"]
    GOOD = SAMPLES["oneliner_good"]

    def test_bad(self):
        for cmd, label in self.BAD.items():
            hits = shells.match_one_liner(cmd)
            self.assertTrue(any(h.startswith(label) for h in hits), f"missed: {cmd!r} -> {hits}")

    def test_good(self):
        for cmd in self.GOOD:
            self.assertEqual(shells.match_one_liner(cmd), [], cmd)


class WebShells(unittest.TestCase):
    def test_bad(self):
        for text in SAMPLES["webshell_bad"]:
            self.assertTrue(shells.scan_webshell_text(text), text)

    def test_good(self):
        for text in SAMPLES["webshell_good"]:
            self.assertEqual(shells.scan_webshell_text(text), [], text)


class ProcNet(unittest.TestCase):
    def test_parse(self):
        text = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   0: 0100007F:1F90 0400A8C0:115C 01 00000000:00000000 00:00000000 00000000  1000        0 424242 1\n")
        r = shells.parse_proc_net(text)[424242]
        self.assertEqual((r["local"], r["remote"], r["state"]), ("127.0.0.1:8080", "192.168.0.4:4444", "ESTABLISHED"))


class Passwd(unittest.TestCase):
    def test_service_account(self):
        pw = ("root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www:/var/www:/bin/bash\n"
              "sshd:x:74:74::/var/empty:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/zsh\n"
              "postgres:x:26:26::/var/lib/pgsql:/bin/bash\n")
        sh = "www-data:$6$abc$def:19000::::::\npostgres:!:19000::::::\n"
        out = {f.key: f for f in shells.analyze_passwd(pw, sh)}
        self.assertEqual(set(out), {"login_shell:www-data", "login_shell:postgres"})
        self.assertEqual(out["login_shell:www-data"].severity, "medium")
        self.assertEqual(out["login_shell:postgres"].severity, "low")
        self.assertNotIn("$6$", str(out["login_shell:www-data"].evidence))   # never copy password hashes


@unittest.skipUnless(sys.platform.startswith("linux"), "uses /proc")
class LiveSocketShell(unittest.TestCase):
    def test_shell_on_a_socket_is_found(self):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        cli = socket.create_connection(srv.getsockname())
        conn, _ = srv.accept()
        p = subprocess.Popen(["/bin/sh", "-c", "read x; sleep 20"], stdin=cli.fileno(), stdout=cli.fileno())
        try:
            time.sleep(0.5)
            out = [f for f in shells.collect() if f.evidence.get("pid") == p.pid]
            self.assertTrue(out, "socket-bound shell not detected")
            f = out[0]
            self.assertEqual(f.category, "shell")
            self.assertEqual(f.severity, "medium")          # loopback peer: tunnel, not an outside attacker
            self.assertEqual(f.action.type, "kill_process")
        finally:
            p.kill(); conn.close(); cli.close(); srv.close()

    def test_webshell_file_found(self):
        with tempfile.TemporaryDirectory() as d:
            up = Path(d) / "uploads"; up.mkdir()
            (up / "avatar.php").write_text("<?php system($_GET['c']); ?>")
            (up / "clean.php").write_text("<?php echo 'hi'; ?>")
            old = shells.WEB_ROOTS
            shells.WEB_ROOTS = (d,)
            try:
                out = {Path(f.evidence["path"]).name: f for f in shells._webshell_files()}
            finally:
                shells.WEB_ROOTS = old
            self.assertEqual(out["avatar.php"].severity, "critical")
            self.assertEqual(out["clean.php"].severity, "high")     # any PHP in an upload folder is suspicious
            self.assertEqual(out["avatar.php"].action.type, "quarantine_file")


if __name__ == "__main__":
    unittest.main()
