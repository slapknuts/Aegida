"""Password values in the Coraza audit log: Aegida flags them; frontdoor.sh scrub removes them."""
import gzip, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aegida_agent.collectors.auth import analyze_waf

FAKE = "Hunter#$Range42x"
def entry(field="password", value=FAKE, body=True):
    msg = (f'[client "100.64.0.10"] Coraza: Warning. Finds basic MongoDB SQL injection attempts '
           f'[file "@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [id "942290"] '
           f'[msg "Finds basic MongoDB SQL injection attempts"] '
           f'[data "Matched Data: $Range found within ARGS:{field}: {value}"] [severity "critical"]')
    return json.dumps({"transaction": {"client_ip": "100.64.0.10", "unix_timestamp": 1764370000000000000,
                       "request": {"method": "POST", "uri": "/login", "headers": {"host": "x"},
                                   "body": f"user=alice&{field}={value}" if body else ""},
                       "is_interrupted": False},
                       "messages": [{"message": "", "error_message": msg, "data": None}]})

class T(unittest.TestCase):
    def test_flags_password_without_copying_it(self):
        out = analyze_waf([entry()])
        f = [x for x in out if x.key == "waf:secret_in_log"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "high")
        self.assertNotIn(FAKE, json.dumps(f[0].evidence))
        self.assertEqual(f[0].evidence["fields"], {"password": 1})

    def test_redacted_and_normal_fields_not_flagged(self):
        out = analyze_waf([entry(value="[redacted]"), entry(field="comment", value="x $where y")])
        self.assertFalse([x for x in out if x.key == "waf:secret_in_log"])

    def test_scrub(self):
        root = tempfile.mkdtemp()
        logdir = Path(root, "var/log/caddy"); logdir.mkdir(parents=True)
        cur = logdir / "coraza-audit.log"
        cur.write_text("\n" + entry() + "\n" + entry(field="comment", value="x $where y", body=False))
        with gzip.open(logdir / "coraza-audit.log.2.gz", "wt") as g:
            g.write(entry(field="new_password") + "\n")
        fakebin = Path(root, "bin"); fakebin.mkdir()
        (fakebin / "systemctl").write_text("#!/bin/sh\nexit 0\n"); (fakebin / "systemctl").chmod(0o755)
        env = dict(os.environ, FD_ROOT=root, SYSTEMCTL=str(fakebin / "systemctl"))
        sh = Path(__file__).resolve().parents[1] / "frontdoor/frontdoor.sh"
        r = subprocess.run(["bash", str(sh), "scrub"], input="SCRUB\n", text=True, capture_output=True, env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("still present: 0", r.stdout)
        text = cur.read_text() + gzip.open(logdir / "coraza-audit.log.2.gz", "rt").read()
        self.assertNotIn(FAKE, text)
        self.assertIn("[redacted]", text)
        self.assertIn("x $where y", text)                 # non-secret fields untouched
        self.assertIn("942290", text)                     # rule id kept for the stats
        self.assertFalse([x for x in analyze_waf(text.splitlines()) if x.key == "waf:secret_in_log"])
        self.assertTrue([x for x in analyze_waf(text.splitlines()) if x.key.startswith("waf:100.")])

    def test_scrub_and_find_cover_caddy_log(self):
        root = tempfile.mkdtemp()
        logdir = Path(root, "var/log/caddy"); logdir.mkdir(parents=True)
        (logdir / "coraza-audit.log").write_text("")
        o = json.loads(entry())
        caddy_line = json.dumps({"level": "error", "ts": 1764370000.1, "logger": "http.handlers.waf",
                                 "msg": o["messages"][0]["error_message"]})
        (logdir / "caddy.log").write_text('{"level":"info","msg":"serving"}\n' + caddy_line + "\n")
        with gzip.open(logdir / "caddy-2026-11-27T10-00-00.000.log.gz", "wt") as g:
            g.write(caddy_line + "\n")
        sh = Path(__file__).resolve().parents[1] / "frontdoor/frontdoor.sh"
        env = dict(os.environ, FD_ROOT=root, SYSTEMCTL="/bin/true")
        f = subprocess.run(["bash", str(sh), "findsecrets"], text=True, capture_output=True, env=env)
        self.assertIn("caddy.log  line 2  field=password", f.stdout)
        self.assertIn("total: 2", f.stdout)
        self.assertNotIn(FAKE, f.stdout + f.stderr)
        r = subprocess.run(["bash", str(sh), "scrub"], input="SCRUB\n", text=True, capture_output=True, env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn(FAKE, r.stdout + r.stderr)
        f = subprocess.run(["bash", str(sh), "findsecrets"], text=True, capture_output=True, env=env)
        self.assertIn("total: 0", f.stdout)
        self.assertNotIn(FAKE, (logdir / "caddy.log").read_text())
        self.assertIn("serving", (logdir / "caddy.log").read_text())
        self.assertFalse([x for x in analyze_waf((logdir / "caddy.log").read_text().splitlines())
                          if x.key == "waf:secret_in_log"])

    def test_scrub_refuses_without_word(self):
        root = tempfile.mkdtemp(); logdir = Path(root, "var/log/caddy"); logdir.mkdir(parents=True)
        (logdir / "coraza-audit.log").write_text(entry())
        sh = Path(__file__).resolve().parents[1] / "frontdoor/frontdoor.sh"
        r = subprocess.run(["bash", str(sh), "scrub"], input="no\n", text=True, capture_output=True,
                           env=dict(os.environ, FD_ROOT=root, SYSTEMCTL="/bin/false"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(FAKE, (logdir / "coraza-audit.log").read_text())

if __name__ == "__main__":
    unittest.main()
