"""Live shell monitor: classification (origin / persistence / risk) and the console's start/end bookkeeping."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from aegida_agent import shell_monitor as sm  # noqa: E402
from aegida_console.db import DB  # noqa: E402


def P(pid, name, cmd="", ppid=0, tty=None, user="alice", exe=None, **kw):
    return {"pid": pid, "ppid": ppid, "name": name, "cmd": cmd or name, "cmdline": (cmd or name).split(),
            "tty": tty, "username": user, "exe": exe or f"/bin/{name.lstrip('-')}", **kw}


class Classify(unittest.TestCase):
    def test_ssh_login(self):
        sh = P(30, "-bash", ppid=20, tty="/dev/pts/0")
        chain = [P(20, "sshd", "sshd: alice@pts/0", ppid=10, remote="100.101.1.5:52344", remote_ip="100.101.1.5"),
                 P(10, "sshd", "sshd: alice [priv]", ppid=1, user="root"), P(1, "systemd", user="root")]
        c = sm.classify(sh, chain, {}, None)
        self.assertEqual((c["origin"], c["persistence"], c["remote_ip"]), ("ssh", "session", "100.101.1.5"))
        self.assertEqual(c["risk"], [])                       # Tailscale address is private

    def test_ssh_from_public_address_is_flagged(self):
        chain = [P(20, "sshd-session", "sshd-session: alice@pts/1", remote="203.0.113.9:4000", remote_ip="203.0.113.9")]
        c = sm.classify(P(30, "bash", ppid=20, tty="/dev/pts/1"), chain, {}, None)
        self.assertTrue(any("public address" in r for r in c["risk"]))

    def test_tmux_is_persistent_and_remembers_ssh_origin(self):
        chain = [P(50, "tmux", "tmux new -s work", ppid=1), P(1, "systemd", user="root")]
        env = {"TMUX": "/tmp/tmux-1000/default,50,0", "SSH_CONNECTION": "192.168.1.20 51000 192.168.1.2 22"}
        c = sm.classify(P(60, "zsh", ppid=50, tty="/dev/pts/3"), chain, env, None)
        self.assertEqual((c["persistence"], c["multiplexer"], c["origin"]), ("multiplexer", "tmux", "ssh"))
        self.assertEqual(c["remote"], "192.168.1.20:51000")

    def test_screen_via_env(self):
        c = sm.classify(P(70, "bash", ppid=69, tty="/dev/pts/4"), [P(69, "SCREEN", ppid=1)], {"STY": "123.pts-1"}, None)
        self.assertEqual(c["persistence"], "multiplexer")
        self.assertEqual(c["multiplexer"], "screen")

    def test_nohup_detached(self):
        c = sm.classify(P(80, "bash", "bash /home/alice/loop.sh", ppid=1), [P(1, "systemd", user="root")], {}, None)
        self.assertEqual(c["persistence"], "detached")

    def test_detached_root_shell_flagged(self):
        c = sm.classify(P(81, "bash", "bash -i", ppid=1, user="root"), [P(1, "systemd", user="root")],
                        {"SSH_CONNECTION": "10.0.0.5 5000 10.0.0.1 22"}, None)
        self.assertEqual((c["origin"], c["persistence"]), ("ssh", "detached"))
        self.assertTrue(any("detached root shell" in r for r in c["risk"]))

    def test_cron_is_service(self):
        chain = [P(90, "cron", ppid=1, user="root"), P(1, "systemd", user="root")]
        c = sm.classify(P(91, "sh", "sh -c /usr/local/bin/backup", ppid=90), chain, {}, None)
        self.assertEqual((c["origin"], c["persistence"]), ("cron", "service"))

    def test_web_server_parent(self):
        chain = [P(100, "php-fpm8.2", ppid=99, user="www-data"), P(99, "php-fpm8.2", ppid=1, user="root")]
        c = sm.classify(P(101, "sh", "sh -c id", ppid=100, user="www-data"), chain, {}, None)
        self.assertEqual(c["origin"], "web server")
        self.assertTrue(c["risk"])

    def test_socket_overrides(self):
        socks = [{"fd": 0, "local": "10.0.0.2:40000", "remote": "203.0.113.200:443", "remote_ip": "203.0.113.200",
                  "state": "ESTABLISHED"}]
        c = sm.classify(P(110, "sh", ppid=1), [P(1, "systemd")], {}, socks)
        self.assertEqual(c["origin"], "network socket")
        self.assertTrue(any("reverse or bind" in r for r in c["risk"]))

    def test_local_terminal_and_ide(self):
        self.assertEqual(sm.classify(P(5, "-zsh", ppid=4, tty="/dev/ttys001"),
                                     [P(4, "login", ppid=3, user="root"), P(3, "Terminal")], {}, None)["origin"],
                         "local terminal")
        self.assertEqual(sm.classify(P(6, "zsh", "zsh -c ls", ppid=2), [P(2, "Code Helper (Plugin)")], {}, None)["origin"],
                         "app / IDE")

    def test_shell_outside_system_dirs(self):
        c = sm.classify(P(7, "bash", ppid=1, exe="/tmp/.x/bash"), [], {}, None)
        self.assertTrue(any("outside system folders" in r for r in c["risk"]))

    def test_helpers(self):
        self.assertTrue(sm.is_ssh_session({"name": "sshd", "cmd": "sshd: bob@notty"}))
        self.assertFalse(sm.is_ssh_session({"name": "sshd", "cmd": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100"}))
        self.assertFalse(sm.is_ssh_session({"name": "sshd", "cmd": "sshd: unknown [net]"}))
        self.assertTrue(sm.is_interactive({"tty": None, "cmdline": ["-bash"]}))
        self.assertFalse(sm.is_interactive({"tty": None, "cmdline": ["sh", "-c", "echo"]}))
        self.assertTrue(sm.is_private("172.20.1.1") and sm.is_private("100.64.0.1") and not sm.is_private("8.8.8.8"))


class LiveSample(unittest.TestCase):
    def test_tick_sees_a_new_shell_start_and_end(self):
        mon = sm.ShellMonitor(Path(tempfile.mkdtemp()))
        mon.tick()
        mon.delivered(len(mon.queue))
        p = subprocess.Popen(["/bin/sh", "-c", "sleep 30; true"])
        try:
            time.sleep(0.3)
            t = mon.tick()
            starts = [e for e in t["events"] if e["type"] == "start" and e["session"]["pid"] == p.pid]
            self.assertEqual(len(starts), 1, "new shell not reported")
            s = starts[0]["session"]
            self.assertFalse(s["interactive"])
            self.assertIn(s["shell"], ("sh", "bash", "dash"))   # macOS /bin/sh is bash
            mon.delivered(len(t["events"]))
        finally:
            p.kill()
            p.wait()
        t = mon.tick()
        self.assertTrue(any(e["type"] == "end" and e["session"]["pid"] == p.pid for e in t["events"]))

    def test_queue_survives_restart(self):
        d = Path(tempfile.mkdtemp())
        mon = sm.ShellMonitor(d)
        mon.queue = [{"type": "end", "ts": 1.0, "sid": "1:1"}]
        mon._save()
        self.assertEqual(sm.ShellMonitor(d).queue[0]["sid"], "1:1")
        self.assertEqual(oct((d / "shell_events.json").stat().st_mode & 0o777), "0o600")


class ConsoleIngest(unittest.TestCase):
    def setUp(self):
        self.db = DB(Path(tempfile.mkdtemp()) / "c.db")
        self.db.x("INSERT INTO agents(id,hostname) VALUES('a1','box')")

    def S(self, sid, started, **kw):
        return {"sid": sid, "kind": "shell", "pid": int(sid.split(":")[0]), "user": "alice", "shell": "bash",
                "started": started, "origin": "ssh", "persistence": "session", "risk": [], **kw}

    def rows(self):
        return {r["sid"]: r for r in self.db.q("SELECT * FROM shell_sessions")}

    def test_lifecycle(self):
        now = time.time()
        a, b = self.S("10:1", now - 100), self.S("11:1", now - 50, persistence="multiplexer")
        self.db.ingest_shells("a1", {"at": now, "sessions": [a, b], "events": [{"type": "start", "ts": a["started"], "session": a}]})
        r = self.rows()
        self.assertIsNone(r["10:1"]["ended"])
        self.assertEqual(r["11:1"]["persistence"], "multiplexer")
        # b gone, with an end event from the agent
        self.db.ingest_shells("a1", {"at": now + 5, "sessions": [a], "events": [{"type": "end", "ts": now + 4, "sid": "11:1"}]})
        self.assertAlmostEqual(self.rows()["11:1"]["ended"], now + 4, places=3)
        # a gone without an event (agent restarted): closed at its last sighting
        self.db.ingest_shells("a1", {"at": now + 60, "sessions": [], "events": []})
        self.assertAlmostEqual(self.rows()["10:1"]["ended"], now + 5, places=3)

    def test_short_shell_seen_only_in_events(self):
        now = time.time()
        c = self.S("12:1", now - 20)
        self.db.ingest_shells("a1", {"at": now, "sessions": [], "events": [
            {"type": "start", "ts": now - 20, "session": c}, {"type": "end", "ts": now - 18, "sid": "12:1", "session": c}]})
        r = self.rows()["12:1"]
        self.assertAlmostEqual(r["ended"] - r["started"], 2, places=3)

    def test_reappearing_shell_is_live_again(self):
        now = time.time()
        a = self.S("13:1", now - 100)
        self.db.ingest_shells("a1", {"at": now, "sessions": [a], "events": []})
        self.db.ingest_shells("a1", {"at": now + 5, "sessions": [], "events": []})   # one missed sample
        self.db.ingest_shells("a1", {"at": now + 10, "sessions": [a], "events": []})
        self.assertIsNone(self.rows()["13:1"]["ended"])

    def test_restart_start_events_are_idempotent(self):
        now = time.time()
        a = self.S("14:1", now - 1000)
        for i in range(3):
            self.db.ingest_shells("a1", {"at": now + i, "sessions": [a], "events": [{"type": "start", "ts": a["started"], "session": a}]})
        self.assertEqual(len(self.db.q("SELECT * FROM shell_sessions")), 1)

    def test_old_ended_pruned(self):
        old = time.time() - 40 * 86400
        self.db.ingest_shells("a1", {"at": time.time(), "sessions": [], "events": [
            {"type": "start", "ts": old, "session": self.S("15:1", old)}, {"type": "end", "ts": old + 1, "sid": "15:1"}]})
        self.assertNotIn("15:1", self.rows())


class HangingTools(unittest.TestCase):
    def test_run_gives_up_on_a_hung_command(self):
        from aegida_agent import util
        t = time.time()
        self.assertEqual(util.run(["sleep", "30"], timeout=1), "")
        self.assertLess(time.time() - t, 6)

    def test_sampling_survives_a_hung_socket_check(self):
        import threading as th
        gate = th.Event()
        orig = sm._stdio_sockets_mac, sm._stdio_sockets_linux
        sm._stdio_sockets_mac = sm._stdio_sockets_linux = lambda *a: gate.wait(60) or {}
        try:
            mon = sm.ShellMonitor()
            for _ in range(2):
                t = time.time()
                mon.tick()
                mon._sock_at = 0            # ask for a new socket check every tick
                self.assertLess(time.time() - t, 5, "tick blocked on the socket check")
        finally:
            gate.set()
            sm._stdio_sockets_mac, sm._stdio_sockets_linux = orig


class SocketShell(unittest.TestCase):
    def test_shell_on_a_tcp_socket_is_seen(self):
        import socket
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        cli = socket.create_connection(srv.getsockname()); conn, _ = srv.accept()
        p = subprocess.Popen(["/bin/bash", "-c", "sleep 20; true"], stdin=cli.fileno(), stdout=cli.fileno())
        try:
            time.sleep(0.3)
            mon = sm.ShellMonitor()
            s = next(x for x in mon.snapshot() if x["pid"] == p.pid)
            self.assertEqual(s["origin"], "network socket")
            self.assertTrue(any("reverse or bind" in r for r in s["risk"]))
        finally:
            p.kill(); p.wait()
            for x in (cli, conn, srv):
                x.close()


if __name__ == "__main__":
    unittest.main()
