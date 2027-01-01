"""Rehearsal of frontdoor.sh against stand-ins (no real Docker/Tailscale/Caddy needed).

  fake docker     : keeps each sidecar's Funnel config in a JSON file; handles serve/funnel/inspect
  fake systemctl  : tracks enabled/active in files, logs every call; start/restart create Caddy's admin socket
  fake caddy      : list-modules / version / validate
  fake front door : one thread per front-door port; speaks PROXY v1/v2-lite, forwards to the app,
                    writes Caddy-style JSON access logs and a Coraza-style audit line for <script>
  fake relay      : plays Tailscale's public relay: routes by Host to whatever the sidecar config says
  backends        : tiny HTTP apps on the real app ports
"""
import http.server
import json
import os
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "frontdoor" / "frontdoor.sh"
APPS = {"app-one": ("app-one-ts", 18095, 19443), "app-two": ("app-two-ts", 15002, 19444),
        "app-three": ("app-three-ts", 15011, 19445), "app-four": ("app-four-ts", 15010, 19446),
        "aegida-demo": ("aegida-demo-ts", 18775, 19447)}
TAILNET = "example.ts.net"
FAIL_FRONTDOOR = {"on": False}

tmp = Path(tempfile.mkdtemp())
root = tmp / "root"
state = tmp / "fake"
(state / "cfg").mkdir(parents=True)
(state / "mnt").mkdir()
bindir = tmp / "bin"
bindir.mkdir()
logdir = root / "var/log/caddy"


def ok(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        sys.exit(1)


# ---------------------------------------------------------------- backends
class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.server.server_address[1] == 18095 and self.headers.get("X-Forwarded-Proto") != "https":
            self.send_response(301)
            self.send_header("Location", "https://" + (self.headers.get("Host") or "") + self.path)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = f"app on {self.server.server_address[1]} host={self.headers.get('Host')}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


for _, (_, port, _) in APPS.items():
    srv = TS(("127.0.0.1", port), App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


# ---------------------------------------------------------------- fake front door (Caddy stand-in)
def front_door(fd_port, app_name, app_port):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", fd_port))
    ls.listen(16)

    def handle(c):
        with c:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = c.recv(4096)
                if not chunk:
                    return
                data += chunk
            client_ip = "127.0.0.1"
            if data.startswith(b"PROXY "):
                line, _, data = data.partition(b"\r\n")
                parts = line.decode().split()
                if len(parts) >= 3:
                    client_ip = parts[2]
            req_line = data.split(b"\r\n", 1)[0].decode()
            method, uri, proto = req_line.split(" ", 2)
            head, _, rest = data.partition(b"\r\n")
            data = head + b"\r\nX-Forwarded-Proto: https" + (b"\r\n" + rest if rest else b"")
            with socket.create_connection(("127.0.0.1", app_port)) as up:
                up.sendall(data)
                resp = b""
                while True:
                    ch = up.recv(65536)
                    if not ch:
                        break
                    resp += ch
            c.sendall(resp)
            status = int(resp.split(b" ", 2)[1])
            logdir.mkdir(parents=True, exist_ok=True)
            with open(logdir / f"{app_name}.log", "a") as f:
                f.write(json.dumps({"request": {"client_ip": client_ip, "remote_ip": client_ip, "method": method,
                                                "uri": uri, "proto": proto}, "status": status}) + "\n")
            if "%3Cscript" in uri or "<script" in uri:
                with open(logdir / "coraza-audit.log", "a") as f:
                    f.write(json.dumps({"transaction": {"client_ip": client_ip, "request": {"uri": uri}},
                                        "messages": [{"data": {"id": 941100, "msg": "XSS"}}]}) + "\n")

    def loop():
        while True:
            c, _ = ls.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


for name, (_, port, fd) in APPS.items():
    front_door(fd, name, port)


# ---------------------------------------------------------------- fake public relay
class Relay(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        app = host.split(".")[0]
        c = APPS[app][0]
        cfg = json.loads((state / "cfg" / f"{c}.json").read_text() or "{}")
        body, code = b"", 502
        tcp = (cfg.get("TCP") or {}).get("443") or {}
        if tcp.get("TCPForward") and not FAIL_FRONTDOOR["on"]:
            fport = int(tcp["TCPForward"].rsplit(":", 1)[1])
            with socket.create_connection(("127.0.0.1", fport)) as s:
                pre = b"PROXY TCP4 203.0.113.77 127.0.0.1 51515 443\r\n" if tcp.get("ProxyProtocol") else b""
                s.sendall(pre + f"GET {self.path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                resp = b""
                while True:
                    ch = s.recv(65536)
                    if not ch:
                        break
                    resp += ch
            code = int(resp.split(b" ", 2)[1])
            body = resp.split(b"\r\n\r\n", 1)[1]
        elif cfg.get("Web") and not tcp.get("TCPForward"):
            target = list(list(cfg["Web"].values())[0]["Handlers"].values())[0]["Proxy"]
            import urllib.request
            req = urllib.request.Request(target + self.path, headers={"Host": host, "X-Forwarded-Proto": "https"})
            with urllib.request.urlopen(req, timeout=5) as r:
                code, body = r.status, r.read()
        if not cfg.get("AllowFunnel"):
            code, body = 404, b"not public"
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


relay = TS(("127.0.0.1", 18888), Relay)
threading.Thread(target=relay.serve_forever, daemon=True).start()

# ---------------------------------------------------------------- fake commands
for name, (c, port, _) in APPS.items():
    (state / "cfg" / f"{c}.json").write_text(json.dumps({
        "TCP": {"443": {"HTTPS": True}},
        "Web": {f"{name}.{TAILNET}:443": {"Handlers": {"/": {"Proxy": f"http://127.0.0.1:{port}"}}}},
        "AllowFunnel": {f"{name}.{TAILNET}:443": True}}))
    (state / "mnt" / c).mkdir()
    shutil.copy(state / "cfg" / f"{c}.json", state / "mnt" / c / "serve.json")

fake_docker = bindir / "docker"
fake_docker.write_text(f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
S = Path({str(state)!r}); TN = {TAILNET!r}
a = sys.argv[1:]
if a[0] == "inspect":
    c = a[1]
    if not (S / "cfg" / f"{{c}}.json").exists(): sys.exit(1)
    fmt = a[3] if len(a) > 3 else ""
    if "Env" in fmt: print("TS_USERSPACE=true\\nTS_SERVE_CONFIG=/config/serve.json")
    elif "Mounts" in fmt: print(f"{{S}}/mnt/{{c}}|/config")
    else: print("[]")
    sys.exit(0)
if a[0] == "exec":
    c, cmd = a[1], a[3:]
    f = S / "cfg" / f"{{c}}.json"
    name = c.removesuffix("-ts")
    host = f"{{name}}.{{TN}}"
    if cmd[:3] == ["serve", "status", "--json"]: print(f.read_text()); sys.exit(0)
    if cmd[:2] == ["funnel", "reset"]: f.write_text("{{}}"); sys.exit(0)
    if cmd[:2] == ["funnel", "--bg"]:
        rest = cmd[2:]
        if rest[0].startswith("--tls-terminated-tcp"):
            tgt = rest[-1].replace("tcp://", "")
            pp = 2 if "--proxy-protocol=2" in rest else None
            cfg = {{"TCP": {{"443": {{"TCPForward": tgt, "TerminateTLS": host, **({{"ProxyProtocol": pp}} if pp else {{}})}}}},
                   "AllowFunnel": {{f"{{host}}:443": True}}}}
        else:
            cfg = {{"TCP": {{"443": {{"HTTPS": True}}}}, "Web": {{f"{{host}}:443": {{"Handlers": {{"/": {{"Proxy": rest[0]}}}}}}}},
                   "AllowFunnel": {{f"{{host}}:443": True}}}}
        f.write_text(json.dumps(cfg)); print("Funnel started"); sys.exit(0)
sys.exit(2)
""")
fake_systemctl = bindir / "systemctl"
fake_systemctl.write_text(f"""#!/bin/sh
S={state}
echo "$1" >> "$S/calls"
SOCK="$FD_ROOT/run/frontdoor-caddy/admin.sock"
mksock() {{ mkdir -p "$(dirname "$SOCK")"; rm -f "$SOCK"
  python3 -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$SOCK"; }}
case "$1" in
  daemon-reload) exit 0 ;;
  enable) exit 0 ;;
  start|restart) touch "$S/active"; mksock ;;
  reload) [ -S "$SOCK" ] && [ ! -f "$S/reload_fail" ] ;;
  is-active) if [ -f "$S/active" ]; then [ "$2" = --quiet ] || echo active; exit 0; else [ "$2" = --quiet ] || echo inactive; exit 3; fi ;;
  status) echo fake ;;
esac
""")
fake_caddy = bindir / "caddy-src"
fake_caddy.write_text("""#!/bin/sh
case "$1" in
  list-modules) printf 'http.handlers.waf\\nhttp.handlers.rate_limit\\ncaddy.listeners.proxy_protocol\\nhttp.handlers.reverse_proxy\\n' ;;
  version) echo "v2.10.2 (fake)" ;;
  validate) [ ! -f "$FAKE_STATE/bad_validate" ] && grep -q "SecRuleEngine" "$3" && grep -q "proxy_protocol" "$3" ;;
esac
""")
for f in (fake_docker, fake_systemctl, fake_caddy):
    f.chmod(f.stat().st_mode | stat.S_IEXEC)

# remap ports in a copy of the script (real ports would clash with nothing here, but keep it hermetic)
script = tmp / "frontdoor.sh"
s = SCRIPT.read_text()
for name, (c, port, fd) in APPS.items():
    real = {"app-one": (8001, 9443), "app-two": (8002, 9444), "app-three": (8003, 9445),
            "app-four": (8004, 9446), "aegida-demo": (8775, 9447)}[name]
    s = s.replace(f'"{name}|{c}|{real[0]}|{real[1]}|', f'"{name}|{c}|{port}|{fd}|')
s = s.replace("http://127.0.0.1:9443/?q=", f"http://127.0.0.1:{APPS['app-one'][2]}/?q=")
script.write_text(s)
env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "FD_ROOT": str(root), "CADDY_SRC": str(fake_caddy),
       "FD_RELAYS": "198.51.100.1 198.51.100.2", "FD_RELAY_URL": "http://127.0.0.1:18888", "FAKE_STATE": str(state)}


def run(args, inp="", **extra):
    r = subprocess.run(["bash", str(script), *args], input=inp, capture_output=True, text=True,
                       env={**env, **extra}, timeout=300)
    return r.returncode, r.stdout + r.stderr


def cfg(c):
    return json.loads((state / "cfg" / f"{c}.json").read_text() or "{}")


# ---------------------------------------------------------------- scenarios
rc, out = run(["check"])
ok(rc == 0 and out.count("straight to the app") == len(APPS) and "Nothing was changed" in out, "check: read-only, sees a direct Funnel per app")
ok(all("/config/serve.json" not in l and "mnt" in l for l in out.splitlines() if "serve.json on host" in l),
   "check: resolves each sidecar's serve.json to its host path")

rc, out = run(["install"], "no\n")
ok(rc != 0 and not (root / "etc/frontdoor/Caddyfile").exists(), "install: wrong gate word changes nothing")

rc, out = run(["install"], "INSTALL\n")
print(out[-2500:]) if rc else None
ok(rc == 0, "install: completes")
cf = (root / "etc/frontdoor/Caddyfile").read_text()
ok("SecRuleEngine DetectionOnly" in cf and cf.count("bind 127.0.0.1") == len(APPS), "install: detection-only, one site per app on 127.0.0.1")
ok('SecAuditLogRelevantStatus "^5"' in cf and "id:100300,phase:5,pass,nolog,ctl:auditEngine=On" in cf,
   "install: audit log keeps only rule matches and 5xx")
lr = root / "etc/logrotate.d/frontdoor-coraza"
ok(lr.exists() and "copytruncate" in lr.read_text() and "coraza-audit.log" in lr.read_text(), "install: audit log is rotated")
ok(out.count("through front door 200") == len(APPS), "install: every app answers identically through its front door")
ok("WAF logged a test attack" in out, "install: WAF logs a test attack")
ok(all("TCPForward" not in json.dumps(cfg(c)) for c, _, _ in APPS.values()), "install: nothing public changed")
unit = (root / "etc/systemd/system/frontdoor-caddy.service").read_text()
ok((root / "etc/frontdoor").stat().st_mode & 0o005 == 0o005, "install: config folder readable by the service account")
ok("CapabilityBoundingSet=" in unit and "ProtectSystem=strict" in unit and "User=caddyfd" in unit, "install: sandboxed unit")
ok("ExecReload=" in unit and "RuntimeDirectory=frontdoor-caddy" in unit and "admin unix/" in cf and "admin off" not in cf,
   "install: Caddy can reload in place (admin API on a private socket, not off)")

rc, out = run(["cutover", "app-one"], "nah\n")
ok(rc != 0 and "TCPForward" not in json.dumps(cfg("app-one-ts")), "cutover: wrong gate word changes nothing")

rc, out = run(["cutover", "app-one"], "CUTOVER\n")
c = cfg("app-one-ts")
ok(rc == 0 and c["TCP"]["443"].get("ProxyProtocol") == 2 and c["TCP"]["443"]["TCPForward"].endswith(":19443"),
   "cutover: Funnel now TLS-terminated TCP + PROXY v2 to the front door")
ok("real visitor IPs" in out, "cutover: front-door log shows the real visitor IP (203.0.113.77), not 127.0.0.1")
persisted = json.loads((state / "mnt/app-one-ts/serve.json").read_text())
ok(persisted == c, "cutover: new config persisted to the sidecar's serve.json")
ok(any(p.name.startswith("app-one.serve.") for p in (root / "var/lib/frontdoor/backup").iterdir()),
   "cutover: original serve.json backed up")
ok("TCPForward" not in json.dumps(cfg("app-two-ts")), "cutover: other apps untouched")

FAIL_FRONTDOOR["on"] = True
rc, out = run(["cutover", "app-two"], "CUTOVER\n")
FAIL_FRONTDOOR["on"] = False
c = cfg("app-two-ts")
ok(rc != 0 and "switching app-two back" in out and "back on the direct route" in out,
   "cutover failure: detected and rolled back automatically")
ok("Web" in c and "TCPForward" not in json.dumps(c), "cutover failure: Funnel is direct again")
ok(json.loads((state / "mnt/app-two-ts/serve.json").read_text()).get("Web"),
   "cutover failure: serve.json NOT overwritten")

rc, out = run(["rollback", "app-one"], "ROLLBACK\n")
c = cfg("app-one-ts")
ok(rc == 0 and "Web" in c and "TCPForward" not in json.dumps(c) and "Rolled back." in out, "rollback: direct route restored")
ok(json.loads((state / "mnt/app-one-ts/serve.json").read_text()).get("Web"), "rollback: serve.json restored")

rc, out = run(["enforce"], "ENFORCE\n")
ok(rc == 0 and "SecRuleEngine On" in (root / "etc/frontdoor/Caddyfile").read_text(), "enforce: WAF switched to blocking")
rc, out = run(["install"], "INSTALL\n")
ok("SecRuleEngine On" in (root / "etc/frontdoor/Caddyfile").read_text(), "install again: keeps the WAF blocking (doesn't reset it)")
rc, out = run(["detect"], "DETECT\n")
ok(rc == 0 and "SecRuleEngine DetectionOnly" in (root / "etc/frontdoor/Caddyfile").read_text(), "detect: back to detection-only")

rc, out = run(["cutover", "bogus"], "CUTOVER\n")
ok(rc != 0 and "unknown app" in out, "cutover: rejects unknown app names")

# ---------------------------------------------------------------- safe rewrites: backup, guard, validate, reload
CF = root / "etc/frontdoor/Caddyfile"
BK = root / "var/lib/frontdoor/backup"
calls = state / "calls"


def backups():
    return sorted(BK.glob("Caddyfile.*"))


calls.write_text("")
n = len(backups())
rc, out = run(["install"], "INSTALL\n")
ok(rc == 0 and "reloaded the new config in place" in out, "install over a running front door: reloads in place")
ok("restart" not in calls.read_text().split(), "install over a running front door: never restarts it")
ok(len(backups()) == n + 1 and "backed up the live Caddyfile to" in out, "install: backs up the live Caddyfile first")

CF.write_text(CF.read_text() + "\n# Shop CRM, added by another script\nhttp://:19999 {\n\tbind 127.0.0.1\n}\n")
before = CF.read_text()
rc, out = run(["install"], "INSTALL\n")
ok(rc != 0 and "http://:19999" in out and "Shop CRM" in out and "would take them offline" in out,
   "install: stops and names a hand-added site block it would drop")
ok(CF.read_text() == before and "Type INSTALL" not in out, "install: stops before asking anything; Caddyfile untouched")
rc, out = run(["enforce"], "ENFORCE\n")
ok(rc == 0 and "http://:19999" in CF.read_text(), "enforce: a mode switch keeps a hand-added block (nothing dropped)")
run(["detect"], "DETECT\n")

rc, out = run(["install"], "INSTALL\n", FRONTDOOR_ALLOW_DROP="http://:19999")
ok(rc == 0 and "http://:19999" not in CF.read_text(), "install: FRONTDOOR_ALLOW_DROP removes a site on purpose")
ok("http://:19999" in backups()[-1].read_text(), "install: the dropped block is in the backup")

(state / "bad_validate").touch()
calls.write_text("")
before = CF.read_text()
rc, out = run(["enforce"], "ENFORCE\n")
(state / "bad_validate").unlink()
ok(rc != 0 and CF.read_text() == before and "reload" not in calls.read_text(),
   "validation failure: live Caddyfile unchanged, Caddy not touched")
ok(not list((root / "etc/frontdoor").glob(".Caddyfile.*")), "validation failure: temp file cleaned up")

(state / "reload_fail").touch()
rc, out = run(["enforce"], "ENFORCE\n")
(state / "reload_fail").unlink()
ok(rc != 0 and "still serving the old one" in out and CF.read_text() == before,
   "reload refused: old Caddyfile put back (Caddy keeps serving it)")

sock = root / "run/frontdoor-caddy/admin.sock"
sock.unlink()                                       # a front door started before this version (admin off)
calls.write_text("")
rc, out = run(["enforce"], "ENFORCE\nno\n")
ok(rc != 0 and "about 2 seconds" in out and CF.read_text() == before and "restart" not in calls.read_text(),
   "old front door: asks before its one restart; 'no' puts the old file back, nothing restarted")
rc, out = run(["enforce"], "ENFORCE\nRESTART\n")
ok(rc == 0 and "SecRuleEngine On" in CF.read_text() and sock.exists(), "old front door: one restart on RESTART, then reloadable")
calls.write_text("")
rc, out = run(["detect"], "DETECT\n")
ok(rc == 0 and calls.read_text().split().count("reload") == 1 and "restart" not in calls.read_text(),
   "after that: mode switches reload, never restart")

# public name differs from the log name (Shop CRM: log crm, public customers)
conf = tmp / "label.conf"
conf.write_text('TAILNET="example.ts.net"\nFRONTDOOR_APPS=("crm|app-one-ts|18095|19443|300|30|customers")\n')
root3 = tmp / "root3"
rc, out = run(["install"], "INSTALL\nRESTART\n", AEGIDA_LOCAL_CONF=str(conf), FD_ROOT=str(root3))
cf3 = (root3 / "etc/frontdoor/Caddyfile").read_text()
ok("# crm: public https://customers.example.ts.net (Funnel in app-one-ts)" in cf3 and "var/log/caddy/crm.log" in cf3
   and "events 30\n" in cf3, "7th field: public name used for the address, name for the log; writes/min unaffected")
ok("crm: app 200, through front door 200" in out, "7th field: local test uses the public name")

# Aegida reads the front-door logs
sys.path.insert(0, str(HERE.parent))
from aegida_agent.collectors import auth  # noqa: E402
lines = auth._read_web_logs([str(logdir / "*.log")])
waf = auth.analyze_waf(lines)
ok(any(f.evidence["ip"] == "127.0.0.1" for f in waf), "Aegida parses the front door's WAF audit log")
print("\nall rehearsal checks passed")
