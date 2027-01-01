import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from aegida_agent import frontdoor_stats as fs  # noqa: E402


def access(ts, ip, status, uri="/"):
    return json.dumps({"ts": ts, "request": {"client_ip": ip, "remote_ip": ip, "method": "GET", "uri": uri},
                       "status": status}) + "\n"


def waf(ts_ns, ip, uri, rules, host="app-one.example.ts.net"):
    msgs = [{"message": f'Coraza: Warning. [id "{rid}"] [msg "{m}"] [ver "OWASP_CRS/4.25.0"]', "data": None}
            for rid, m in rules]
    return json.dumps({"transaction": {"unix_timestamp": ts_ns, "client_ip": ip,
                                       "request": {"uri": uri, "headers": {"host": [host]}}},
                       "messages": msgs}) + "\n"


class Apps(unittest.TestCase):
    def test_apps_from_caddyfile(self):
        text = ("# blog: public https://blog.example.ts.net (Funnel in blog-ts) -> here -> app 127.0.0.1:8080\n"
                "http://:9443 {\n bind 127.0.0.1\n}\n# not an app block\nhttp://:9999 {\n}\n")
        self.assertEqual(fs.apps_from_caddyfile(text), {"blog": ("blog-ts", 9443)})


class Stats(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.cf = self.d / "Caddyfile"
        self.cf.write_text("SecRuleEngine DetectionOnly\n"
                           "# app-one: public https://app-one.example.ts.net (Funnel in app-one-ts) -> here -> app 127.0.0.1:8001\n"
                           "http://:9443 {\n events 300\n events 30\n}\n"
                           "# app-two: public https://app-two.example.ts.net (Funnel in app-two-ts) -> here -> app 127.0.0.1:8002\n"
                           "http://:9444 {\n events 300\n events 30\n}\n"
                           "# app-three: public https://app-three.example.ts.net (Funnel in app-three-ts) -> here -> app 127.0.0.1:8003\n"
                           "http://:9445 {\n events 60\n events 10\n}\n")
        self.s = fs.FrontdoorStats(self.d, self.cf)
        self.now = time.time()

    def test_counts_rotation_and_incremental(self):
        f = self.d / "app-one.log"
        f.write_text(access(self.now, "203.0.113.1", 200) * 5 + access(self.now, "203.0.113.2", 429) * 2 +
                     access(self.now - 3600 * 30, "1.1.1.1", 200))   # older than 24h: ignored
        (self.d / "app-three.log").write_text(access(self.now - 3600, "203.0.113.3", 502))
        sm = self.s.summary(with_status=False)
        self.assertEqual(sm["totals"]["requests"], 8)
        self.assertEqual(sm["totals"]["rate_limited"], 2)
        self.assertEqual(sm["totals"]["s5xx"], 1)
        self.assertEqual(sm["totals"]["unique_visitors"], 3)
        self.assertEqual(sum(sm["requests_by_app"]["app-one"]), 7)
        self.assertEqual(sm["requests_by_app"]["app-three"][-2], 1, "previous hour bucket")
        self.assertEqual(len(sm["hours"]), 24)
        # incremental: only the new line is read
        with open(f, "a") as fh:
            fh.write(access(self.now, "203.0.113.9", 200))
        self.assertEqual(self.s.summary(with_status=False)["totals"]["requests"], 9)
        # partial line is held back until complete
        with open(f, "a") as fh:
            fh.write('{"ts": %f, "request": {"client_ip": "9.9.9.9"}' % self.now)
        self.assertEqual(self.s.summary(with_status=False)["totals"]["requests"], 9)
        with open(f, "a") as fh:
            fh.write(', "status": 200}\n')
        self.assertEqual(self.s.summary(with_status=False)["totals"]["requests"], 10)
        # rotation: file replaced with a new, shorter one -> read from the start, nothing double-counted
        os.rename(f, self.d / "app-one.log.1")
        f.write_text(access(self.now, "203.0.113.10", 200))
        sm = self.s.summary(with_status=False)
        self.assertEqual(sm["totals"]["requests"], 11)

    def test_waf_real_format(self):
        ns = int(self.now * 1e9)
        (self.d / "coraza-audit.log").write_text(
            waf(ns, "198.51.100.7", "/?q=<script>", [(941100, "XSS Attack Detected via libinjection"),
                                                    (949110, "Inbound Anomaly Score Exceeded (Total Score: 20)")]) * 3 +
            waf(ns, "192.0.2.5", "/search", [(942100, "SQL Injection Attack Detected via libinjection")]))
        sm = json.loads(json.dumps(self.s.summary(with_status=False)))   # as the console receives it
        self.assertEqual(sm["totals"]["waf_flagged"], 4)
        self.assertEqual(sm["totals"]["waf_would_block"], 3)
        self.assertEqual(sm["top_rules"][0], ["XSS Attack Detected via libinjection (941100)", 3])
        self.assertEqual(sm["top_waf_ips"][0], ["198.51.100.7", 3])
        self.assertEqual(sm["waf_flagged"][-1], 4)
        self.assertEqual(sm["recent_waf"][0]["host"], "app-one.example.ts.net")
        self.assertTrue(sm["recent_waf"][-1]["would_block"])
        json.dumps(sm)   # must be JSON-serialisable for the console

    def test_server_error_message_format(self):
        """Exactly what srv-01's Coraza writes: message empty, rule text in error_message, data null."""
        ns = int(self.now * 1e9)

        def entry(ip, rules, uri="/"):
            msgs = [{"actionset": "", "message": "", "data": None,
                     "error_message": f'[client "{ip}"] Coraza: Warning. {m} [file "@owasp_crs/X.conf"] [line "1"] '
                                      f'[id "{rid}"] [rev ""] [msg "{m}"] [data ""] [severity "critical"]'}
                    for rid, m in rules]
            return json.dumps({"transaction": {"unix_timestamp": ns, "client_ip": ip, "request": {"uri": uri},
                                               "is_interrupted": False}, "messages": msgs}) + "\n"
        lines = (entry("100.64.0.10", [(942290, "Finds basic MongoDB SQL injection attempts")]) +
                 entry("203.0.113.66", [(930130, "Restricted File Access Attempt"),
                                        (949110, "Inbound Anomaly Score Exceeded (Total Score: 5)")], "/.git/HEAD") * 4 +
                 json.dumps({"transaction": {"unix_timestamp": ns, "client_ip": "203.0.113.66"},
                             "messages": []}) + "\n")            # status-only audit entry: not a WAF hit
        (self.d / "coraza-audit.log").write_text(lines)
        sm = json.loads(json.dumps(self.s.summary(with_status=False)))
        self.assertEqual(sm["totals"]["waf_flagged"], 5)
        self.assertEqual(sm["totals"]["waf_would_block"], 4)
        self.assertEqual(sm["top_rules"][0], ["Restricted File Access Attempt (930130)", 4])
        self.assertIn(["Finds basic MongoDB SQL injection attempts (942290)", 1], sm["top_rules"])
        self.assertEqual(sm["top_waf_ips"][0], ["203.0.113.66", 4])

    def test_newline_before_entry_style(self):
        """srv-01's Coraza: each entry is preceded (not followed) by a newline, so the newest has none after it."""
        ns = int(self.now * 1e9)

        def e(ip):
            return json.dumps({"transaction": {"unix_timestamp": ns, "client_ip": ip},
                               "messages": [{"message": "", "data": None,
                                             "error_message": 'Coraza: Warning. X [file "f"] [id "930130"] [msg "X"]'}]})
        f = self.d / "coraza-audit.log"
        f.write_text(e("1.1.1.1"))                      # first entry, no newline at all
        self.assertEqual(self.s.summary(with_status=False)["totals"]["waf_flagged"], 1, "newest entry counted now")
        with open(f, "a") as fh:
            fh.write("\n" + e("2.2.2.2"))               # next entry brings the newline with it
        self.assertEqual(self.s.summary(with_status=False)["totals"]["waf_flagged"], 2, "no double count, no lag")
        with open(f, "a") as fh:
            fh.write("\n" + e("3.3.3.3")[:40])           # genuinely half-written entry: wait
        self.assertEqual(self.s.summary(with_status=False)["totals"]["waf_flagged"], 2)
        with open(f, "a") as fh:
            fh.write(e("3.3.3.3")[40:])
        self.assertEqual(self.s.summary(with_status=False)["totals"]["waf_flagged"], 3)

    def test_status_parsing(self):
        with mock.patch.object(fs, "run", lambda cmd, timeout=10: "active\n" if cmd[0] == "systemctl" else
                               ('{"TCP":{"443":{"TCPForward":"127.0.0.1:9443"}}}' if "app-one-ts" in cmd else '{"Web":{}}')), \
                mock.patch.object(fs.shutil, "which", lambda n: "/usr/bin/docker" if n == "docker" else None):
            st = self.s.summary()["status"]
        self.assertEqual(st["service"], "active")
        self.assertEqual(st["waf_mode"], "DetectionOnly")
        apps = {a["name"]: a for a in st["apps"]}
        self.assertTrue(apps["app-one"]["cut_over"])
        self.assertFalse(apps["app-two"]["cut_over"])
        self.assertEqual(apps["app-one"]["per_min"], 300)
        self.assertEqual(apps["app-three"]["writes_per_min"], 10)
        self.assertEqual(st["crowdsec"], {"installed": False})


if __name__ == "__main__":
    unittest.main(verbosity=2)
