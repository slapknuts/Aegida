"""Bait pages: decoys.yaml and its path list agree; Aegida's numbers and findings from the front-door logs."""
import json
import re
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from aegida_agent import frontdoor_stats as fs  # noqa: E402

CADDY = """
# bait-paths shop on: /.env /.git/config /api/x
# shop: public https://store.example.ts.net (Funnel in shop-ts) -> here -> app 127.0.0.1:8080
http://:9443 {
}

# bait-paths blog off: /.env /.git/config /api/x
# blog: public https://blog.example.ts.net (Funnel in blog-ts) -> here -> app 127.0.0.1:8081
http://:9444 {
}
"""


class Decoys(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        (self.d / "Caddyfile").write_text(CADDY)
        self.s = fs.FrontdoorStats(self.d, self.d / "Caddyfile")
        self.now = time.time() - 60
        self.journal = ""
        p = mock.patch.object(fs, "run", lambda cmd, timeout=10: self.journal if cmd[0] == "journalctl" else "")
        p.start()
        self.addCleanup(p.stop)

    def access(self, app, ip, uri, bait=None, dt=0.0, ua="bot/1"):
        o = {"ts": self.now + dt, "status": 200 if bait else 403,
             "request": {"client_ip": ip, "uri": uri, "headers": {"User-Agent": [ua]}}}
        if bait:
            o.update(bait=bait, bait_page="dotenv", bait_actor="classic_script")
        with open(self.d / f"{app}.log", "a") as f:
            f.write(json.dumps(o) + "\n")

    def chicane(self, sess, path, action="canary_hit", dt=0.0, ua="bot/1", **kw):
        t = datetime.fromtimestamp(self.now + dt, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "789Z"
        self.journal += json.dumps({"time": t, "http.path": path, "http.user_agent": ua, "defense.session": sess,
                                    "defense.action": action, **kw}) + "\n"

    def test_path_list_matches_policy(self):
        t = (REPO / "frontdoor/decoys.yaml").read_text()
        listed = re.search(r"^# bait-paths: (.*)$", t, re.M)[1].split()
        used = [p.strip() for m in re.findall(r"^    paths: \[(.*)\]$", t, re.M) for p in m.split(",")]
        self.assertEqual(sorted(listed), sorted(used))

    def test_caddyfile_still_lists_apps(self):
        self.assertEqual(fs.apps_from_caddyfile(CADDY), {"shop": ("shop-ts", 9443), "blog": ("blog-ts", 9444)})

    def test_counts_and_findings(self):
        self.access("shop", "203.0.113.5", "/.env?x=1", bait="shadow_fake_win")
        self.access("shop", "203.0.113.5", "/about")
        self.access("blog", "203.0.113.6", "/.ENV")
        self.access("shop", "100.64.0.9", "/.git/config", bait="shadow_fake_win")
        b = self.s.summary(with_status=False)["bait"]
        self.assertEqual((b["served"], b["asked"], b["asked_by_site"]), (2, 1, [("blog", 1)]))
        f = {x.key: x.severity for x in fs.bait_findings(b)}
        self.assertEqual(f, {"bait_taken:203.0.113.5": "low", "bait_taken:100.64.0.9": "info"})

    def test_reused_secret(self):
        self.access("shop", "203.0.113.5", "/.env", bait="x")
        self.chicane("aaaa", "/.env")
        self.access("shop", "198.51.100.9", "/api/x", bait="x", dt=5, ua="agent/2")
        self.chicane("bbbb", "/api/x", "canary_token_replay", dt=5, ua="agent/2",
                     **{"defense.canary_issuer_session_hash": "aaaa", "defense.canary_origin_path": "/.env"})
        for _ in range(2):                                     # the second read must not count it twice
            b = json.loads(json.dumps(self.s.summary(with_status=False)))["bait"]
        self.assertEqual([(e["ip"], e["given_to"], e["same_visitor"]) for e in b["reused"]], [("198.51.100.9", "203.0.113.5", False)])
        f = {x.key: x.severity for x in fs.bait_findings(b)}
        self.assertEqual(f, {"bait_reused:198.51.100.9": "high", "bait_taken:203.0.113.5": "low"})

    def test_waf_hits_on_served_bait_are_not_attacks_that_got_through(self):
        def waf(host, uri):
            return json.dumps({"transaction": {"unix_timestamp": int(self.now * 1e9), "client_ip": "203.0.113.5",
                               "request": {"uri": uri, "headers": {"host": [host]}}, "response": {"status": 200}},
                               "messages": [{"data": {"id": 942100, "msg": "SQLi"}}]}) + "\n"
        (self.d / "coraza-audit.log").write_text(waf("store.example.ts.net", "/.env?id=1' or 1=1") +
                                                 waf("store.example.ts.net", "/items?id=1' or 1=1") +
                                                 waf("blog.example.ts.net", "/.env?id=1' or 1=1"))
        sm = self.s.summary(with_status=False)
        self.assertEqual(sm["totals"]["waf_flagged"], 2)
        self.assertEqual(sorted(e["uri"].split("?")[0] for e in sm["possible_bypass"]), ["/.env", "/items"])

    def test_no_bait_lines_in_an_older_caddyfile(self):
        (self.d / "Caddyfile").write_text(CADDY.replace("# bait-paths", "# x"))
        self.access("shop", "203.0.113.5", "/.env")
        b = self.s.summary(with_status=False)["bait"]
        self.assertEqual((b["sites"], b["served"], b["asked"]), ({}, 0, 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
