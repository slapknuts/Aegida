"""Windows agent end to end: the client's own Go code (all but the window, the installer and the Windows reads) against a
real console over pinned TLS. Needs Go 1.24+:
  python3 tests/windows_e2e.py
"""
import atexit
import http.cookiejar
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["AEGIDA_KEYSTORE"] = "file"      # never the real macOS Keychain from a test console
from aegida_agent.signing import canonical  # noqa: E402
from aegida_console import auth  # noqa: E402
from aegida_console.server import App, phone_link  # noqa: E402

GUI, TLS = 18775, 18776
tmp = Path(tempfile.mkdtemp())
subprocess.run(["go", "build", "-o", str(tmp / "harness"), "."], cwd=ROOT / "windows", check=True)
con = subprocess.Popen([sys.executable, "-m", "aegida_console", "--gui", f"127.0.0.1:{GUI}", "--agent-listen", f"0.0.0.0:{TLS}",
                        "--state", str(tmp / "console")], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
atexit.register(con.terminate)
for _ in range(50):
    line = con.stdout.readline()
    if "fingerprint" in line:
        fp = line.rsplit(" ", 1)[1].strip(" )\n")
        break
else:
    raise SystemExit("console did not start")
IP = os.environ.get("AEGIDA_TEST_IP")      # a private address of this machine: the client refuses any other kind
if not IP:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        u.connect(("10.255.255.255", 9))
        IP = u.getsockname()[0]
n_ok = 0


def ok(c, m):
    global n_ok
    print(("PASS " if c else "FAIL ") + m)
    if not c:
        sys.exit(1)
    n_ok += 1


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
CSRF = None


def ui(path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{GUI}" + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "X-CSRF-Token": CSRF or ""})
    try:
        with opener.open(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


_, r = ui("/api/ui/setup", {"username": "admin", "password": "correct horse battery"})
_, r = ui("/api/ui/login/mfa-setup", {"ticket": r["ticket"], "code": auth.totp_at(r["secret"], int(time.time() // 30))})
CSRF = r["csrf"]
state, status = tmp / "agent.json", tmp / "status.json"
pc_proc = subprocess.Popen([str(tmp / "harness"), str(state), str(status)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, text=True)
atexit.register(pc_proc.terminate)


def pc(*a):
    pc_proc.stdin.write(json.dumps(a) + "\n")
    pc_proc.stdin.flush()
    return json.loads(pc_proc.stdout.readline())


def findings(st="open"):
    return {f["key"]: f for f in ui(f"/api/ui/findings?status={st}")[1]}


def agent():
    return ui("/api/ui/agents")[1][0]


def last_result():
    c = ui("/api/ui/commands")[1][0]
    return c["status"], (c["result"] or {}).get("message", "")


# --- setup link
e = ui("/api/ui/enroll-code", {})[1]
for bad, why in (("https://example.com/", "isn't an Aegida"), (phone_link("8.8.8.8", TLS, "abcdefgh", fp), "outside your home"),
                 (phone_link("100.64.0.1.evil.example", TLS, "abcdefgh", fp), "outside your home"),
                 (phone_link("172.32.0.1", TLS, "abcdefgh", fp), "outside your home"), (phone_link(IP, TLS, "x", fp), "damaged")):
    ok(why in pc("enroll", bad, "x")["error"], f"link refused: {why}")
ok("fingerprint mismatch" in pc("enroll", phone_link(IP, TLS, e["code"], "0" * 64), "x")["error"], "wrong certificate refused")
r = pc("enroll", phone_link(IP, TLS, e["code"], fp), "Test laptop\n")
ok(r["enrolled"] and "error" not in r, "computer enrolls (so the wrong-certificate try never spent the code)")
ok("already connected" in pc("enroll", phone_link(IP, TLS, e["code"], fp), "x")["error"], "a second link can't take over a connected computer")
ok(oct(state.stat().st_mode)[-3:] == "600", "secrets file is private")

# --- first report
today = time.strftime("%Y-%m-%d")
base = {"Product": "Windows 10 Home", "Edition": "Core", "DisplayVersion": "25H2", "Client": True, "Build": 26200, "UBR": 7171, "UAC": True,
        "Tailscale": True}
checks = {k: {"ok": True, "data": v} for k, v in {
    "antivirus": [{"Name": "Windows Defender", "State": 397568}], "firewall_products": [], "firewall": [], "defender": [
        {"RealTime": True, "Tamper": True, "Mode": "Normal", "SignatureAge": 0}], "defender_exclusions": [], "defender_history": [],
    "updates": [today], "encryption": [True], "smb1": [False], "guest": [False], "administrators": ["PC\\alice"], "scheduled_tasks": [],
    "wmi_consumers": [], "listeners": [], "root_certificates": [], "failed_sign_ins": [2]}.items()}
pc("snapshot", base, checks)
ok(pc("sync", True, 0)["ok"], "first report sent")
ok(set(findings()) == {"admin:pc\\alice"}, "a healthy computer reports no problems")
a = agent()
ok(a["hostname"] == "Test laptop" and a["os"] == "Windows" and a["last_meta"]["windows"]["product"] == "Windows 11 Home", "agent card data")

sick = {**base, "UAC": False, "Software": ["AnyDesk", "Solitaire Deluxe", "TeamViewer 15", "TeamViewer"], "DisguisedFiles": ["invoice.pdf.exe"],
        "Autostarts": [
            {"Kind": "service", "Name": "GoodSvc", "Command": r"C:\Program Files\Good\g.exe", "Target": r"C:\Program Files\Good\g.exe", "Signature": "valid"},
            {"Kind": "sign-in program", "Name": "upd", "User": "sam", "Command": r"C:\Users\sam\AppData\Local\Temp\u.exe",
             "Target": r"C:\Users\sam\AppData\Local\Temp\u.exe", "Signature": "unsigned"}]}
sick_checks = {**checks, "antivirus": {"ok": True, "data": [{"Name": "Windows Defender", "State": 393472}]},
               "defender": {"ok": True, "data": [{"RealTime": False, "Tamper": False, "Mode": "Normal", "SignatureAge": 1}]},
               "firewall": {"ok": True, "data": ["Public"]}, "smb1": {"ok": False, "error": "Access denied"}}
pc("snapshot", sick, sick_checks)
pc("sync", True, 0)
f = findings()
ok(set(f) == {"admin:pc\\alice", "uac_off", "antivirus_off", "firewall_off", "remote_control:AnyDesk", "remote_control:TeamViewer",
              "disguised:invoice.pdf.exe", "service::goodsvc", "sign-in program:sam:upd"}, "exactly the planted problems are reported")
ok(f["service::goodsvc"]["severity"] == "info" and f["sign-in program:sam:upd"]["severity"] == "high", "severities")
ok("Solitaire" not in status.read_text(), "ordinary programs' names never leave the computer")
ok(agent()["last_meta"]["collectors"] == {"smb1": {"ok": False, "error": "Access denied"}}, "a failed check is shown as failed")
s = json.loads(status.read_text())
secrets = json.loads(state.read_text())
ok(secrets["token"] not in status.read_text() and secrets["sign_key"] not in status.read_text() and s["Host"] == "Test laptop", "window's file has no secrets")
ok(all(h["hostname"] != "Test laptop" for h in ui("/api/ui/shells?hours=24")[1]["hosts"]), "left out of the Shells tab")

# --- commands
ui("/api/ui/command", {"agent_id": a["id"], "type": "rebaseline"})
pc("sync", False, 0)
ok(last_result() == ("done", "baseline rebuilt") and all(x["new_since_baseline"] == 0 for x in findings().values()), "signed rebaseline obeyed")
sick["Software"].append("RustDesk")
sick["Autostarts"][0]["Signature"] = "unsigned"
sick["UAC"] = True
pc("snapshot", sick, sick_checks)
ui("/api/ui/command", {"agent_id": a["id"], "type": "scan"})
pc("sync", False, 0)
f = findings()
ok(last_result() == ("done", "scan complete: 9 findings"), "signed scan obeyed")
ok({k for k, v in f.items() if v["new_since_baseline"]} == {"remote_control:RustDesk", "service::goodsvc"}, "only what changed counts as new")
ok("uac_off" not in f and "uac_off" in findings("resolved"), "a fixed problem resolves itself")
pc("snapshot", base, {"broken": 1})
pc("sync", True, 0)
ok(set(findings()) >= {"antivirus_off", "firewall_off"}, "if PowerShell fails, earlier findings aren't marked fixed")
pc("snapshot", sick, sick_checks)
ui("/api/ui/command", {"agent_id": a["id"], "type": "scan"})
pc("sync", False, 3700)
ok(last_result() == ("failed", "expired before the computer checked in; send it again"), "an hour-old command isn't obeyed")
payload, sig = sqlite3.connect(tmp / "console" / "console.db").execute(
    "SELECT payload, sig FROM commands WHERE type='scan' AND status='done'").fetchone()
signed = canonical(json.loads(payload)).decode()
pc("reload")
ok("replayed" in pc("handle", {"signed": signed, "sig": sig})["result"]["message"], "replayed command refused, even after a restart")
ok(pc("handle", {"signed": signed.replace("scan", "wipe"), "sig": sig})["result"] is None, "tampered command ignored")
ok(pc("handle", {"payload": json.loads(payload), "sig": sig})["result"] is None, "command without the signed text ignored")
App(tmp / "console").queue_command(a["id"], "action", {"action": {"type": "kill_process", "target": "1"}})
pc("sync", False, 0)
ok(last_result() == ("failed", "refused: this computer only accepts scan and rebaseline"), "even a validly signed action is refused")

# --- offline, pause, removal
pc("console", f"https://{IP}:18799")
r = pc("sync", True, 0)
ok(not r["ok"] and "Couldn't reach" in r["last_error"] and json.loads(status.read_text())["Unsent"], "console asleep: says so, keeps the report")
pc("console", f"https://{IP}:{TLS}")
before = agent()["last_scan"]
r = pc("sync", False, 0)
ok(r["ok"] and not r["last_error"] and agent()["last_scan"] > before, "saved report sent at the next check-in")
n_open = len(findings())
r = pc("pause")
ok(r["paused"] and agent()["last_meta"].get("paused") and len(findings()) == n_open, "pause: console told, findings kept")
seen = agent()["last_seen"]
pc("reload")
ok(not pc("sync", True, 0)["ok"] and agent()["last_seen"] == seen, "paused computer sends nothing, even after a restart")
pc("resume")
ok(pc("sync", False, 0)["ok"] and not agent()["last_meta"].get("paused"), "resumed")
ui("/api/ui/revoke", {"agent_id": a["id"]})
ok(pc("sync", True, 0)["removed"] and not pc("sync", True, 0)["ok"], "revoked in the console: it stops for good")
e = ui("/api/ui/enroll-code", {})[1]
ok(pc("enroll", phone_link(IP, TLS, e["code"], fp), "Test laptop")["enrolled"], "and can be connected again with a new link")
print(f"\nall {n_ok} Windows client checks passed")
