"""Accounts, two-factor, lockout, roles and temporary users, exercised over real HTTP."""
import http.client
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from aegida_console import auth  # noqa: E402
from aegida_console.server import App, make_handler  # noqa: E402

PUBLIC = "demo.example.ts.net"


class Client:
    def __init__(self, port, host="127.0.0.1", headers=None):
        self.port, self.host, self.extra, self.cookie, self.csrf = port, host, headers or {}, None, None

    def call(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": self.host, "Content-Type": "application/json", **self.extra}
        if self.cookie:
            h["Cookie"] = self.cookie
        if self.csrf and method == "POST":
            h["X-CSRF-Token"] = self.csrf
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = json.loads(r.read() or b"{}")
        sc = r.getheader("Set-Cookie")
        if sc and sc.startswith("aegida_sid="):
            self.cookie = sc.split(";")[0]
            self.raw_cookie = sc
        if isinstance(data, dict) and data.get("csrf"):
            self.csrf = data["csrf"]
        return r.status, data


def code_for(secret, offset=0):
    return auth.totp_at(secret, int(time.time() // 30) + offset)


class Accounts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.app = App(Path(cls.tmp.name))
        cls.app.public_hosts = {PUBLIC}
        cls.app.trust_proxy = True
        s = socket.socket(); s.bind(("127.0.0.1", 0)); cls.port = s.getsockname()[1]; s.close()
        cls.srv = ThreadingHTTPServer(("127.0.0.1", cls.port), make_handler(cls.app, gui=True))
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        # first-run admin, from this machine
        c = Client(cls.port)
        st, d = c.call("POST", "/api/ui/setup", {"username": "alice", "password": "correct-horse-battery-9"})
        assert st == 200 and d["step"] == "mfa_setup", d
        cls.admin_secret = d["secret"]
        st, d = c.call("POST", "/api/ui/login/mfa-setup", {"ticket": d["ticket"], "code": code_for(d["secret"])})
        assert st == 200, d
        cls.admin = c

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.tmp.cleanup()

    def login(self, user, pw, secret=None, host="127.0.0.1", fwd=None):
        c = Client(self.port, host, {"X-Forwarded-For": fwd} if fwd else None)
        st, d = c.call("POST", "/api/ui/login", {"username": user, "password": pw})
        return c, st, d

    def test_setup_only_once_and_only_locally(self):
        c = Client(self.port, PUBLIC, {"X-Forwarded-For": "203.0.113.5"})
        st, d = c.call("GET", "/api/ui/state")
        self.assertFalse(d["setup_needed"])
        st, _ = c.call("POST", "/api/ui/setup", {"username": "evil", "password": "x" * 20})
        self.assertEqual(st, 409)

    def test_password_alone_is_not_enough(self):
        # wait for a fresh step so the setup code can't collide with the replay rule
        c, st, d = self.login("alice", "correct-horse-battery-9")
        self.assertEqual((st, d["step"]), (200, "mfa"))
        self.assertNotIn("csrf", d)
        st, _ = c.call("GET", "/api/ui/agents")
        self.assertEqual(st, 401)

    def test_unknown_user_same_message(self):
        _, st1, d1 = self.login("nobody-here", "whatever-password-1")
        _, st2, d2 = self.login("alice", "wrong-password-xyz-1")
        self.assertEqual((st1, d1["error"]), (st2, d2["error"]))
        auth.clear_failures(self.app.db, auth.by_name(self.app.db, "alice")["id"])

    def test_temp_viewer_flow_lockout_and_replay(self):
        st, d = self.admin.call("POST", "/api/ui/users/create",
                                {"username": "visitor", "duration": "24h", "role": "admin"})
        self.assertEqual(st, 200, d)
        self.assertEqual(d["user"]["role"], "viewer")          # temp accounts are forced to view-only
        pw = d["password"]
        # over the public name, like Funnel
        c, st, d = self.login("visitor", pw, host=PUBLIC, fwd="198.51.100.20")
        self.assertEqual(d["step"], "mfa_setup")              # temp users skip pw change, never skip 2FA
        secret, ticket = d["secret"], d["ticket"]
        st, d = c.call("POST", "/api/ui/login/mfa-setup", {"ticket": ticket, "code": "000000"})
        self.assertEqual(st, 403)
        st, d = c.call("POST", "/api/ui/login/mfa-setup", {"ticket": ticket, "code": code_for(secret)})
        self.assertEqual(st, 200, d)
        self.assertIn("Secure", c.raw_cookie)
        st, d = c.call("GET", "/api/ui/state")
        self.assertEqual(d["me"]["role"], "viewer")
        # read is fine, every change is refused
        self.assertEqual(c.call("GET", "/api/ui/findings")[0], 200)
        for path in ("/api/ui/enroll-code", "/api/ui/command", "/api/ui/approve", "/api/ui/autofix", "/api/ui/users/create"):
            st, d = c.call("POST", path, {})
            self.assertEqual(st, 403, path); self.assertTrue(d.get("view_only"))
        self.assertEqual(c.call("GET", "/api/ui/users")[0], 403)
        # replay: the code just used can't be used again
        c2, st, d = self.login("visitor", pw, host=PUBLIC)
        st, d = c2.call("POST", "/api/ui/login/mfa", {"ticket": d["ticket"], "code": code_for(secret)})
        self.assertEqual(st, 403)
        # two more wrong codes -> 3 strikes (the replay counts) -> locked
        c3, st, d = self.login("visitor", pw, host=PUBLIC)
        st, d = c3.call("POST", "/api/ui/login/mfa", {"ticket": d["ticket"], "code": "111111"})
        self.assertEqual(st, 403)
        st, d = c3.call("POST", "/api/ui/login/mfa", {"ticket": d.get("ticket") or "", "code": "222222"})
        c3b, st, d = self.login("visitor", pw, host=PUBLIC)
        st, d = c3b.call("POST", "/api/ui/login/mfa", {"ticket": d["ticket"], "code": "222222"})
        self.assertIn("locked", d["error"])
        c4, st, d = self.login("visitor", pw, host=PUBLIC)
        self.assertEqual(st, 403); self.assertIn("locked", d["error"])
        # admin unlocks; revoke kills the live session immediately
        uid = auth.by_name(self.app.db, "visitor")["id"]
        self.assertEqual(self.admin.call("POST", "/api/ui/users/action", {"id": uid, "op": "unlock"})[0], 200)
        self.assertEqual(self.admin.call("POST", "/api/ui/users/action", {"id": uid, "op": "disable"})[0], 200)
        self.assertEqual(c.call("GET", "/api/ui/findings")[0], 401)

    def test_expiry_ends_sessions(self):
        st, d = self.admin.call("POST", "/api/ui/users/create", {"username": "shortlived", "duration": "1h"})
        pw = d["password"]
        c, st, d = self.login("shortlived", pw)
        st, _ = c.call("POST", "/api/ui/login/mfa-setup", {"ticket": d["ticket"], "code": code_for(d["secret"])})
        self.assertEqual(c.call("GET", "/api/ui/agents")[0], 200)
        self.app.db.x("UPDATE users SET expires_at=? WHERE username='shortlived'", (time.time() - 1,))
        self.assertEqual(c.call("GET", "/api/ui/agents")[0], 401)
        _, st, d = self.login("shortlived", pw)
        self.assertEqual((st, d["error"]), (403, "this account has expired"))

    def test_permanent_user_must_change_password_and_admin_guards(self):
        st, d = self.admin.call("POST", "/api/ui/users/create", {"username": "analyst", "duration": "permanent", "role": "viewer"})
        c, st, d2 = self.login("analyst", d["password"])
        self.assertEqual(d2["step"], "password")
        st, e = c.call("POST", "/api/ui/login/password", {"ticket": d2["ticket"], "password": d["password"]})
        self.assertEqual(st, 400)                               # same as the one handed out
        st, e = c.call("POST", "/api/ui/login/password", {"ticket": d2["ticket"], "password": "Blue-Kettle-Sunrise-77"})
        self.assertEqual(e["step"], "mfa_setup")
        me = auth.by_name(self.app.db, "alice")["id"]
        st, e = self.admin.call("POST", "/api/ui/users/action", {"id": me, "op": "delete", "confirm": "DELETE"})
        self.assertEqual(st, 400)                               # can't delete yourself / last admin
        uid = auth.by_name(self.app.db, "analyst")["id"]
        st, e = self.admin.call("POST", "/api/ui/users/action", {"id": uid, "op": "delete"})
        self.assertEqual(st, 400)                               # typed confirmation required
        st, e = self.admin.call("POST", "/api/ui/users/action", {"id": uid, "op": "delete", "confirm": "DELETE"})
        self.assertEqual(st, 200)

    def test_bad_host_rejected(self):
        c = Client(self.port, "attacker.example")
        self.assertEqual(c.call("GET", "/api/ui/state")[0], 421)


class Migration(unittest.TestCase):
    def test_old_admin_password_becomes_admin_user_needing_2fa(self):
        with tempfile.TemporaryDirectory() as d:
            from aegida_console.db import DB
            db = DB(Path(d) / "console.db")
            db.set_setting("admin_pw", auth.hash_pw("old-admin-password-1"))
            db.con.close()
            app = App(Path(d))
            u = auth.by_name(app.db, "admin")
            self.assertEqual(u["role"], "admin")
            self.assertEqual(u["totp_secret"], "")
            self.assertTrue(auth.check_pw("old-admin-password-1", u["pw_hash"]))


if __name__ == "__main__":
    unittest.main()
