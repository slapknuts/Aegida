"""Phone agent end to end: the Android app's own Java (all but the screens and the Android setting reads) against a
real console over pinned TLS. Needs a JDK (11+) and the Android 14 framework jar that android/build.sh downloads:
  python3 tests/phone_e2e.py [ANDROID_JAR]
"""
import atexit
import http.cookiejar
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from aegida_console import auth  # noqa: E402
from aegida_console.server import phone_link  # noqa: E402

JAR = sys.argv[1] if len(sys.argv) > 1 else str(Path.home() / ".cache/aegida/android-all-14.jar")
tmp = Path(tempfile.mkdtemp())
src = [str(ROOT / f"android/src/app/aegida/phone/{n}.java")
       for n in ("Agent", "ConsoleClient", "Finding", "Rules", "SetupLink", "Snapshot")]
subprocess.run(["javac", "--release", "8", "-Xlint:-options", "-encoding", "UTF-8", "-cp", JAR, "-d", str(tmp / "cls"), *src,
                str(ROOT / "android/test/Harness.java")], check=True, stderr=subprocess.DEVNULL)

os.environ["AEGIDA_KEYSTORE"] = "file"      # never the real macOS Keychain from a test console


def console(state, gui, tls):
    p = subprocess.Popen([sys.executable, "-m", "aegida_console", "--gui", f"127.0.0.1:{gui}", "--agent-listen",
                          f"0.0.0.0:{tls}", "--state", str(tmp / state)], cwd=ROOT, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True)
    atexit.register(p.terminate)
    for _ in range(50):
        line = p.stdout.readline()
        if "fingerprint" in line:
            return line.rsplit(" ", 1)[1].strip(" )\n")
    raise SystemExit("console did not start")


fp = console("console", 18765, 18766)
IP = os.environ.get("AEGIDA_TEST_IP")      # a private address of this machine: the app refuses to connect to any other kind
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


opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
CSRF = None


def ui(path, body=None):
    req = urllib.request.Request("http://127.0.0.1:18765" + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "X-CSRF-Token": CSRF or ""})
    try:
        with opener.open(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


_, r = ui("/api/ui/setup", {"username": "admin", "password": "correct horse battery"})
_, r = ui("/api/ui/login/mfa-setup", {"ticket": r["ticket"], "code": auth.totp_at(r["secret"], int(time.time() // 30))})
CSRF = r["csrf"]

jvm = subprocess.Popen(["java", "-cp", f"{tmp / 'cls'}{os.pathsep}{JAR}", "app.aegida.phone.Harness"], stdin=subprocess.PIPE,
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
atexit.register(jvm.terminate)


def phone(*a):
    jvm.stdin.write("\t".join(map(str, a)) + "\n")
    jvm.stdin.flush()
    return json.loads(jvm.stdout.readline())


def findings(status="open"):
    return {f["key"]: f for f in ui(f"/api/ui/findings?status={status}")[1]}


def agent():
    return ui("/api/ui/agents")[1][0]


def last_result():
    c = ui("/api/ui/commands")[1][0]
    return c["status"], (c["result"] or {}).get("message", "")


# --- setup link
st, e = ui("/api/ui/enroll-code", {})
ok(st == 200 and e["phone_link"].startswith("aegida://enroll?c=https%3A%2F%2F") and e["fingerprint"] == fp, "console makes a phone setup link")
try:
    import qrcode  # noqa: F401
    ok(e["phone_qr"].startswith("data:image/svg+xml"), "with a QR code")
except ImportError:
    print("SKIP QR code (qrcode package not installed)")
link = phone_link(IP, e["agent_port"], e["code"], fp)
ok("isn't an Aegida" in phone("enroll", "https://example.com/", "x")["error"], "other links refused")
for host in ("8.8.8.8", "evil.example", "100.64.0.1.evil.example", "172.32.0.1"):
    ok("outside your home" in phone("enroll", phone_link(host, 8766, "abcdefgh", fp), "x")["error"], f"link to {host} refused")
r = phone("enroll", phone_link(IP, e["agent_port"], e["code"], "0" * 64), "x")
ok(r["error"].startswith("SSL") and not r["enrolled"], "wrong certificate refused in the TLS handshake")
r = phone("enroll", link, "Test phone")
ok(r["enrolled"] and "error" not in r, "phone enrolls (so the wrong-certificate try never spent the code)")
ok("already connected" in phone("enroll", link, "x")["error"], "a second link can't take over a connected phone")

# --- first report
phone("patch", "2026-03-01")
phone("lock", "off")
phone("failed", "wireless_debugging", "SecurityException")
phone("app", "com.android.chrome", "Chrome", "system", "", "")
phone("app", "com.tailscale.ipn", "Tailscale", "user", "com.android.vending", "user")
phone("app", "com.anydesk.anydeskandroid", "AnyDesk", "user", "com.android.vending", "system")
phone("app", "com.fake.bank", "Bank Update", "user", "com.google.android.packageinstaller", "system")
phone("app", "com.carrier.game", "Carrier Game", "user", "com.carrier.stub", "system")
phone("app", "app.aegida.phone", "Aegida", "user", "", "")
phone("accessibility", "com.fake.bank")
phone("accessibility", "com.android.chrome")
phone("sms", "com.fake.bank")
r = phone("sync", "force", 0)
ok(r["synced"], "first report sent")
f = findings()
ok(set(f) == {"patch_age", "screen_lock", "remote_control:com.anydesk.anydeskandroid", "sideload:com.fake.bank",
              "other_installer:com.carrier.game", "accessibility:com.fake.bank", "sms_app:com.fake.bank"},
   "exactly the planted problems are reported, nothing about ordinary apps")
ok(f["accessibility:com.fake.bank"]["severity"] == "high" and f["sideload:com.fake.bank"]["severity"] == "medium"
   and f["other_installer:com.carrier.game"]["severity"] == "info", "severities")
ok("Tailscale" not in r["report"] and "Chrome" not in r["report"], "ordinary apps' names never leave the phone")
a = agent()
ok(a["hostname"] == "Test phone" and a["os"] == "Android" and a["last_meta"]["phone"]["security_patch"] == "2026-03-01", "agent card data")
ok(a["last_meta"]["collectors"] == {"wireless_debugging": {"ok": False, "error": "SecurityException"}}, "a check the phone refused is shown as failed")
ok(all(h["hostname"] != "Test phone" for h in ui("/api/ui/shells?hours=24")[1]["hosts"]), "phone left out of the Shells tab")
ok(ui("/api/ui/findings?category=phone")[0] == 200, "category filter")

# --- commands
ui("/api/ui/command", {"agent_id": a["id"], "type": "rebaseline"})
phone("sync", "due", 0)
ok(last_result() == ("done", "baseline rebuilt"), "signed rebaseline from the console obeyed")
ok(all(x["new_since_baseline"] == 0 for x in findings().values()), "known findings no longer count as new")
phone("lock", "on")
phone("app", "com.new.thing", "New Thing", "user", "", "")
ui("/api/ui/command", {"agent_id": a["id"], "type": "scan"})
phone("sync", "due", 0)
ok(last_result()[0] == "done" and "scan complete" in last_result()[1], "signed scan obeyed")
f = findings()
ok(f["sideload:com.new.thing"]["new_since_baseline"] == 1 and f["sideload:com.fake.bank"]["new_since_baseline"] == 0, "only the new app counts as new")
ok("screen_lock" not in f and findings("resolved")["screen_lock"], "a fixed problem resolves itself")
ui("/api/ui/command", {"agent_id": a["id"], "type": "scan"})
phone("sync", "due", 3700)
ok(last_result() == ("failed", "expired before the phone checked in; send it again"), "an hour-old command isn't obeyed")

# --- hostile console traffic: take a real signed command straight from the database
import sqlite3  # noqa: E402
con = sqlite3.connect(tmp / "console" / "console.db")
from aegida_agent.signing import canonical  # noqa: E402
payload, sig = con.execute("SELECT payload, sig FROM commands WHERE type='scan' AND status='done'").fetchone()
signed = canonical(json.loads(payload)).decode()
ok("replayed" in phone("handle", json.dumps({"signed": signed, "sig": sig}), 0)["result"]["message"], "replayed command refused")
ok("result" not in phone("handle", json.dumps({"signed": signed.replace("scan", "wipe"), "sig": sig}), 0), "tampered command ignored")
ok("result" not in phone("handle", json.dumps({"payload": json.loads(payload), "sig": sig}), 0), "command without the signed text ignored")
from aegida_console.server import App  # noqa: E402
app = App(tmp / "console")
app.queue_command(a["id"], "action", {"action": {"type": "kill_process", "target": "1"}})
phone("sync", "due", 0)
ok(last_result() == ("failed", "refused: this phone only accepts scan and rebaseline"), "even a validly signed action is refused")

# --- offline, pause, removal
phone("console", f"https://{IP}:18799")
r = phone("sync", "force", 0)
ok(not r["synced"] and "Couldn't reach" in r["last_error"], "console asleep: says so, keeps the report")
phone("console", f"https://{IP}:18766")
before = agent()["last_scan"]
r = phone("sync", "due", 0)
ok(r["synced"] and "last_error" not in r and agent()["last_scan"] > before, "saved report sent at the next check-in")
n_open = len(findings())
r = phone("pause")
ok(r["paused"] and agent()["last_meta"].get("paused") and len(findings()) == n_open, "pause: console told, findings kept")
seen = agent()["last_seen"]
ok(not phone("sync", "force", 0)["synced"] and agent()["last_seen"] == seen, "paused phone sends nothing")
phone("resume")
ok(phone("sync", "due", 0)["synced"] and not agent()["last_meta"].get("paused"), "resumed")
ui("/api/ui/revoke", {"agent_id": a["id"]})
r = phone("sync", "force", 0)
ok(r["removed"] and not phone("sync", "force", 0)["synced"], "revoked in the console: phone stops for good")
r = phone("disconnect")
ok(not r["enrolled"] and "report" not in r, "disconnect wipes everything the app stored")
print(f"\nall {n_ok} phone checks passed")
