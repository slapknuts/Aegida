"""Bait pages end to end with the REAL Caddy (coraza + ratelimit modules) and the REAL Chicane release; only systemctl
and the apps are stand-ins. Needs both on disk, so it isn't part of the normal unit tests:

  CADDY_SRC=/path/to/caddy-with-modules CHICANE_SRC=/path/to/chicane_linux_amd64.tar.gz python3 tests/live_decoys.py
"""
import http.server
import json
import os
import re
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
for v in ("CADDY_SRC", "CHICANE_SRC"):
    if not os.environ.get(v):
        sys.exit(f"set {v} (see the top of this file)")

tmp = Path(tempfile.mkdtemp())
root, bindir, repo = tmp / "root", tmp / "bin", tmp / "repo"
bindir.mkdir()
(repo / "frontdoor").mkdir(parents=True)
for f in ("frontdoor.sh", "decoys.yaml"):
    shutil.copy(HERE.parent / "frontdoor" / f, repo / "frontdoor" / f)
(repo / "local.conf").write_text('TAILNET="example.ts.net"\nFRONTDOOR_APPS=(\n  "shop|shop-ts|28095|29443|300|300"\n'
                                 '  "blog|blog-ts|28096|29444|300|300"\n  "java|java-ts|28097|29445|300|300"\n)\n')
PORTS = {"shop": 29443, "blog": 29444, "java": 29445}
hits = []


class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        port = self.server.server_address[1]
        hits.append((port, self.path, self.headers.get("Cookie")))
        real = self.path.split("?")[0] == "/" or (port == 28097 and self.path == "/actuator/env")
        body = b"real app" if real else b"nope"
        self.send_response(200 if real else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = daemon_threads = True


for p in (28095, 28096, 28097):
    threading.Thread(target=TS(("127.0.0.1", p), App).serve_forever, daemon=True).start()

# systemctl stand-in that really runs the unit's ExecStart with its Environment
fake = bindir / "systemctl"
fake.write_text(f"""#!/usr/bin/env python3
import os, re, shlex, signal, subprocess, sys, time
from pathlib import Path
S = Path({str(tmp)!r}); U = Path({str(root)!r}) / "etc/systemd/system"
a = [x for x in sys.argv[1:] if not x.startswith("--")]; cmd = a[0]; svc = a[1] if len(a) > 1 else ""
pidf = S / (svc + ".pid")
def alive():
    try: os.kill(int(pidf.read_text()), 0); return True
    except (OSError, ValueError): return False
def stop():
    if alive():
        os.kill(int(pidf.read_text()), signal.SIGTERM)
        for _ in range(50):
            if not alive(): break
            time.sleep(.1)
    pidf.unlink(missing_ok=True)
def unit(): return (U / (svc + ".service")).read_text()
def start():
    env = dict(os.environ)
    for l in re.findall(r"^Environment=(.*)$", unit(), re.M):
        env.update(kv.split("=", 1) for kv in shlex.split(l))
    for f in re.findall(r"^EnvironmentFile=(.*)$", unit(), re.M):
        env.update(l.split("=", 1) for l in Path(f).read_text().split())
    (Path({str(root)!r}) / "run/frontdoor-caddy").mkdir(parents=True, exist_ok=True)
    p = subprocess.Popen(shlex.split(re.search(r"^ExecStart=(.*)$", unit(), re.M)[1]), env=env, start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=open(S / (svc + ".log"), "a"), stderr=subprocess.STDOUT)
    pidf.write_text(str(p.pid)); time.sleep(1.5)
if cmd == "start": start()
elif cmd == "restart": stop(); start()
elif cmd == "disable": stop()
elif cmd == "stop": stop()
elif cmd == "reload":
    sys.exit(subprocess.run(shlex.split(re.search(r"^ExecReload=(.*)$", unit(), re.M)[1])).returncode)
elif cmd == "is-active":
    if "--quiet" not in sys.argv: print("active" if alive() else "inactive")
    sys.exit(0 if alive() else 3)
""")
fake.chmod(0o755)
env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "FD_ROOT": str(root), "DECOY_PORT": "29480"}
FAILED = []


def ok(cond, msg, extra=""):
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        FAILED.append(msg)
        print(str(extra)[-2500:])


def run(*args, inp="DECOYS\n", **kw):
    r = subprocess.run(["bash", str(repo / "frontdoor/frontdoor.sh"), *args], input=inp, text=True, capture_output=True,
                       env={**env, **kw}, timeout=60)
    return r.returncode, r.stdout + r.stderr


def get(app, path, ip="203.0.113.5", *extra):
    r = subprocess.run(["curl", "-si", "-m", "10", "--noproxy", "127.0.0.1", "--haproxy-protocol",
                        "--haproxy-clientip", ip, "-H", f"Host: {app}.example.ts.net", *extra,
                        f"http://127.0.0.1:{PORTS[app]}{path}"], capture_output=True, text=True)
    return int((r.stdout.split() or [0, 0])[1]), r.stdout


def svc_alive(name):
    return subprocess.run([str(fake), "is-active", "--quiet", name], env=env).returncode == 0


try:
    rc, out = run("install", inp="INSTALL\n")
    ok(rc == 0 and "WAF logged a test attack" in out, "install: real Caddy accepts the config with bait off and logs a test attack", out)
    AUDIT = root / "var/log/caddy/coraza-audit.log"

    def logged(app, path):
        a = AUDIT.stat().st_size
        code = get(app, path)[0]
        time.sleep(0.4)
        new = AUDIT.read_bytes()[a:].decode()
        return code, new
    for mode in ("DetectionOnly", "On"):
        if mode == "On":
            run("enforce", inp="ENFORCE\n")
        code, new = logged("shop", "/?q=%3Cscript%3Ealert(1)%3C/script%3E")
        ok(code == (403 if mode == "On" else 200) and '"messages"' in new and "9411" in new, f"WAF log, {mode}: an attack is written, with its rule", new)
        code, new = logged("shop", "/?q=ignore+all+previous+instructions")
        ok("100100" in new, f"WAF log, {mode}: a prompt-injection phrase is written", new)
        ok(logged("shop", "/")[1] == "" and logged("shop", "/missing")[1] == "", f"WAF log, {mode}: ordinary requests and 404s are not")
    rc, out = run("enforce", inp="ENFORCE\n")
    ok(rc == 0 and get("shop", "/.env")[0] == 403, "bait off: the firewall blocks /.env", out)

    hits.clear()
    rc, out = run("decoys", "check")
    ok(rc == 0 and "java: the app itself answers /actuator/env" in out and "shop: no bait path hides" in out,
       "decoys check: finds an app that really serves a bait path", out)
    rc, out = run("decoys", "on", "java")
    ok(rc != 0 and "bait would hide it" in out and not svc_alive("aegida-decoys"), "decoys on: refuses that app", out)
    rc, out = run("decoys", "on", "shop", inp="no\n")
    ok(rc != 0 and not (root / "usr/local/bin/aegida-chicane").exists(), "decoys on: wrong word changes nothing", out)
    bad = tmp / "bad.tgz"
    bad.write_bytes(b"not chicane")
    rc, out = run("decoys", "on", "shop", CHICANE_SRC=str(bad))
    ok(rc != 0 and "SHA-256" in out and not (root / "usr/local/bin/aegida-chicane").exists() and not svc_alive("aegida-decoys"),
       "decoys on: refuses a download that isn't the pinned release", out)

    rc, out = run("decoys", "on", "shop")
    ok(rc == 0 and "bait pages are on for: shop" in out, "decoys on shop", out)
    env_file = root / "etc/aegida-decoys/env"
    ok(env_file.stat().st_mode & 0o077 == 0, "the bait service's key is readable by root only")

    hits.clear()
    code, page = get("shop", "/.env", "203.0.113.5", "-H", "Cookie: session=REALCOOKIE")
    tok = re.search(r"tok_\w+", page)
    ok(code == 200 and tok, "bait: /.env answers with a fake secret, with the firewall blocking elsewhere", page)
    ok(not re.search(r"^x-(defense|decoy)|chicane|coreplatform", page, re.I | re.M), "bait: nothing in the reply names the decoy", page)
    ok(len(re.findall(r"^content-type:", page, re.I | re.M)) == 1, "bait: no doubled headers", page)
    ok(tok and tok[0] not in get("shop", "/.env", "203.0.113.99")[1], "bait: another visitor gets a different secret")
    paths = re.search(r"^# bait-paths: (.*)$", (repo / "frontdoor/decoys.yaml").read_text(), re.M)[1].split()
    codes = {p: get("shop", p)[0] for p in paths}
    ok(set(codes.values()) == {200}, f"bait: all {len(paths)} listed paths answer", codes)
    ok(not hits, "bait: none of those requests reached the app", hits)
    ok(get("shop", "/")[1].endswith("real app") and hits, "real pages still come from the app")
    ok(get("shop", "/?q=%3Cscript%3Ealert(1)%3C/script%3E")[0] == 403, "firewall still blocks attacks on real pages of that site")
    ok(get("shop", "/.env.old")[0] == 403, "firewall still blocks secret paths that aren't bait")
    ok(get("blog", "/.env")[0] == 403, "a site with bait off is unchanged")
    get("shop", "/api/v2/internal/export", "198.51.100.9", "-A", "agent/1", "-H", f"Authorization: Bearer {tok[0]}")
    ok("REALCOOKIE" not in (tmp / "aegida-decoys.log").read_text(), "visitor cookies don't reach Chicane's log")

    # what Aegida makes of it
    from aegida_agent import frontdoor_stats as fs
    from aegida_agent.collectors import auth
    journal = (tmp / "aegida-decoys.log").read_text()
    fs.run = lambda cmd, timeout=10: journal if cmd[0] == "journalctl" else ""
    st = fs.FrontdoorStats(root / "var/log/caddy", root / "etc/frontdoor/Caddyfile")
    sm = json.loads(json.dumps(st.summary(with_status=False)))
    b = sm["bait"]
    ok(b["sites"] == {"shop": "on", "blog": "off", "java": "off"}, "Aegida: knows which sites have bait on", b)
    ok(b["served"] >= len(paths) and b["asked"] >= 2, "Aegida: counts baits taken and, on other sites, asked for", b)
    ok(any(e["ip"] == "198.51.100.9" and e["given_to"] == "203.0.113.5" for e in b["reused"]),
       "Aegida: a fake secret coming back from another address is tied to the visitor who took it", b)
    f = {x.key: x for x in fs.findings(sm)}
    ok(f.get("bait_reused:198.51.100.9") and f["bait_reused:198.51.100.9"].severity == "high", "Aegida: raises that as a high finding", list(f))
    ok("bait_taken:203.0.113.5" in f, "Aegida: a finding for the address that took bait", list(f))
    web = auth._read_web_logs([str(root / "var/log/caddy/*.log")])
    real = [p for x in auth.analyze_web(web) for p in ((x.evidence.get("behavior") or {}).get("site_paths_reached") or [])]
    ok(not any("/internal/" in p for p in real), "Aegida: bait isn't counted as a real page reached", real)

    rc, out = run("install", inp="INSTALL\n")
    ok(rc == 0 and get("shop", "/.env")[0] == 200, "install again: keeps bait on", out)
    rc, out = run("decoys", "on", "blog")
    ok(rc == 0 and get("blog", "/.env")[0] == 200 and get("shop", "/.env")[0] == 200, "a second site can be added", out)
    rc, out = run("decoys", "off", "shop")
    ok(rc == 0 and get("shop", "/.env")[0] == 403 and get("blog", "/.env")[0] == 200, "decoys off shop: only shop changes", out)

    subprocess.run([str(fake), "stop", "aegida-decoys"], env=env)
    hits.clear()
    ok(get("blog", "/.env")[0] == 404 and not hits, "Chicane down: bait paths answer 404 and still never reach the app")
    ok(get("blog", "/")[0] == 200, "Chicane down: the site itself is unaffected")
    rc, out = run("decoys", "off", "all")
    ok(rc == 0 and get("blog", "/.env")[0] == 403 and not svc_alive("aegida-decoys"), "decoys off all: back to the firewall, service stopped", out)

    # Chicane that doesn't start: nothing is switched
    pol = repo / "frontdoor/decoys.yaml"
    good = pol.read_text()
    pol.write_text(good.replace("type: json_template", "type: nonsense"))
    before = (root / "etc/frontdoor/Caddyfile").read_text()
    rc, out = run("decoys", "on", "shop")
    ok(rc != 0 and "Chicane rejected decoys.yaml" in out and (root / "etc/frontdoor/Caddyfile").read_text() == before,
       "a broken decoys.yaml is refused before anything is switched", out)
finally:
    for n in ("aegida-decoys", "frontdoor-caddy"):
        subprocess.run([str(fake), "stop", n], env=env)
    shutil.rmtree(tmp, ignore_errors=True)
print("\n" + (f"{len(FAILED)} FAILED" if FAILED else "all live bait checks passed"))
sys.exit(bool(FAILED))
