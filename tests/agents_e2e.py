"""End-to-end for the AI agents page: two enrolled agents push inventories (Mac + srv-01 fixtures) and reports;
rules (built-in toggle, custom add/validate/delete) and automatic fixing are exercised through the real API.
  python3 tests/agents_e2e.py            run checks, stop
  python3 tests/agents_e2e.py --serve    run checks, keep the console up on 127.0.0.1:18865 (password below)"""
import http.cookiejar
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from fixtures_agents import FAKE_PAT, server, mac  # noqa: E402
from aegida_agent.agent_inventory import build, findings  # noqa: E402
from aegida_agent.client import Console  # noqa: E402
from aegida_agent.model import Finding, SuggestedAction  # noqa: E402

PW = "correct horse battery"
tmp = Path(tempfile.mkdtemp())
# never the real macOS Keychain from a test console
os.environ["AEGIDA_KEYSTORE"] = "file"
proc = subprocess.Popen([sys.executable, "-m", "aegida_console", "--gui", "127.0.0.1:18865",
                         "--agent-listen", "127.0.0.1:18866", "--state", str(tmp / "console")],
                        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
fp = None
for _ in range(50):
    line = proc.stdout.readline()
    if "fingerprint" in line:
        fp = line.rsplit(" ", 1)[1].strip(" )\n")
        break
assert fp, "console did not start"
ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or (proc.terminate(), sys.exit(1)))
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
CSRF = None


def ui(path, body=None):
    req = urllib.request.Request("http://127.0.0.1:18865" + path, data=json.dumps(body).encode() if body is not None else None,
                                 method="POST" if body is not None else "GET", headers={"Content-Type": "application/json"})
    if CSRF:
        req.add_header("X-CSRF-Token", CSRF)
    try:
        r = opener.open(req)
        return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


try:
    from aegida_console import auth as _auth
    st, r = ui("/api/ui/setup", {"username": "admin", "password": PW})
    st, r = ui("/api/ui/login/mfa-setup", {"ticket": r["ticket"], "code": _auth.totp_at(r["secret"], int(time.time() // 30))})
    CSRF = r["csrf"]
    agents = {}
    for name, snap, osname in (("MacBook-Pro.local", mac(), "macOS"), ("SRV-01", server(), "Linux")):
        code = ui("/api/ui/enroll-code", {})[1]["code"]
        reg = Console("https://127.0.0.1:18866", None, fp).call("POST", "/api/agent/enroll",
                                                                {"code": code, "hostname": name, "os": osname, "version": "0.5.0"})
        c = Console("https://127.0.0.1:18866", reg["token"], fp)
        if name == "SRV-01":
            snap.models = {"models": [
                {"path": "/srv/hf/evil/pytorch_model.bin", "name": "evil/demo", "format": "pytorch", "size": 1000,
                 "owner": "Hugging Face cache", "imports_dangerous": ["posix.system"], "unsafe": ["loading it would run: posix.system"]},
                {"path": "/srv/models/tiny.gguf", "name": "Tiny", "format": "gguf", "size": 2000, "quant": "Q4_K_M"}],
                "stats": {"roots": ["/srv"]}}
            snap.routers = {"routers": [{"ip": "192.168.1.1", "vendor": "Netgear", "model": "R6400", "role": "main",
                                         "upnp": True, "issues": []}], "stats": {"gateway": "192.168.1.1"}}
            snap.network_ai = {"services": [{"ip": "192.168.1.99", "port": 11434, "scope": "lan", "name": "gpu", "product": "Ollama",
                                             "auth": "none", "models": ["mistral:7b"]}], "stats": {"hosts": 253}}
        inv = build(snap)
        ok(FAKE_PAT not in json.dumps(inv) and "zzzzzzzz" not in json.dumps(inv), f"{name}: inventory carries no secret values")
        ok(c.call("POST", "/api/agent/ai-inventory", inv).get("ok"), f"{name}: inventory accepted")
        fs = findings(inv)
        fs.append(Finding("vuln", "fix:agent_files_private", "Make AI agent files private (configs, memory, history)", "medium",
                          "confirmed", {"fix_id": "agent_files_private"}, host=name,
                          action=SuggestedAction("apply_fix", "agent_files_private", extra={"params": {"files": {"/x": "0o600"}},
                                                                                             "reversible": True, "risk": "low"})))
        if name == "SRV-01":
            fs.append(Finding("vuln", "fix:linux_ollama_bind", "Stop exposing Ollama to the whole network", "critical",
                              "confirmed", {}, host=name,
                              action=SuggestedAction("apply_fix", "linux_ollama_bind", extra={"params": {}, "reversible": True, "risk": "medium"})))
        for f in fs:
            f.host = name
        rep = {"meta": {"categories": ["agents", "vuln"], "host": name}, "findings": [f.to_dict() for f in fs]}
        resp = c.call("POST", "/api/agent/report", rep)
        ok(resp.get("auto_fixes_queued") == [], f"{name}: nothing automated before you allow it")
        agents[name] = (reg["agent_id"], c, rep)

    st, d = ui("/api/ui/ai-agents")
    ok(st == 200 and len(d["hosts"]) == 2, "AI agents API returns both hosts")
    all_agents = [a for h in d["hosts"] for a in h["inventory"]["agents"]]
    ok(any(a["name"] == "Ollama" and a["host"] == "MacBook-Pro.local" for a in all_agents), "Mac Ollama in inventory")
    ok(any(a["name"] == "Open WebUI" for a in all_agents), "srv-01 Open WebUI in inventory")
    ok(len(d["rules"]["builtin"]) >= 15 and "tool_capability" in d["rules"]["fields"], "rule catalog served")

    # built-in rule toggle changes the score
    cd = next(a for a in all_agents if a["name"] == "Claude Desktop")
    before = cd["posture"]["fails"]
    ok(ui("/api/ui/rules/toggle", {"id": "secrets", "enabled": False})[0] == 200, "switch off a built-in rule")
    cd2 = next(a for h in ui("/api/ui/ai-agents")[1]["hosts"] for a in h["inventory"]["agents"] if a["name"] == "Claude Desktop")
    ok(cd2["posture"]["fails"] == before - 1 and any(c.get("disabled") for c in cd2["posture"]["checks"]),
       "switched-off rule no longer costs points, still shown")
    ui("/api/ui/rules/toggle", {"id": "secrets", "enabled": True})
    ok(ui("/api/ui/rules/toggle", {"id": "nope", "enabled": False})[0] == 404, "unknown built-in rule rejected")

    # custom rules
    st, r = ui("/api/ui/rules/save", {"title": "Root in a container", "status": "fail", "applies_to": "any",
                                      "conditions": [{"field": "container_network", "op": "equals", "value": "host"},
                                                     {"field": "user", "op": "equals", "value": "root"}], "refs": ["ASI03"]})
    ok(st == 200 and r["id"].startswith("r_"), "custom rule saved")
    rid = r["id"]
    ow = next(a for h in ui("/api/ui/ai-agents")[1]["hosts"] for a in h["inventory"]["agents"] if a["name"] == "Open WebUI")
    ok(any(c["id"] == rid and c["status"] == "fail" for c in ow["posture"]["checks"]), "custom rule matches Open WebUI (host network + root)")
    mac_ollama = next(a for h in ui("/api/ui/ai-agents")[1]["hosts"] for a in h["inventory"]["agents"] if a["name"] == "Ollama")
    ok(not any(c["id"] == rid for c in mac_ollama["posture"]["checks"]), "custom rule doesn't match Mac Ollama")
    for bad, why in (({"title": "x", "status": "fail", "conditions": [{"field": "rm -rf", "op": "equals", "value": "1"}]}, "unknown field"),
                     ({"title": "x", "status": "fail", "conditions": [{"field": "name", "op": "matches", "value": "(a+)+$"}]}, "catastrophic regex"),
                     ({"title": "x", "status": "fail", "conditions": [{"field": "ram_mb", "op": "gt", "value": "lots"}]}, "non-numeric gt"),
                     ({"title": "", "status": "fail", "conditions": [{"field": "name", "op": "equals", "value": "a"}]}, "empty title"),
                     ({"title": "x", "status": "block", "conditions": [{"field": "name", "op": "equals", "value": "a"}]}, "bad status")):
        ok(ui("/api/ui/rules/save", bad)[0] == 400, f"invalid rule rejected: {why}")
    st, r2 = ui("/api/ui/rules/save", {"title": "Messaging tools", "status": "warn",
                                       "conditions": [{"field": "tool_capability", "op": "equals", "value": "messaging"}]})
    ok(ui("/api/ui/rules/delete", {"id": r2["id"]})[0] == 200, "custom rule deleted")

    # automatic fixing
    cands = {c["fix_id"]: c for c in ui("/api/ui/ai-agents")[1]["autofix"]["candidates"]}
    ok(cands["agent_files_private"]["eligible"] and not cands["linux_ollama_bind"]["eligible"], "only low-risk reversible fixes are eligible")
    ok(ui("/api/ui/autofix", {"fix_id": "linux_ollama_bind", "enabled": True, "confirm": "AUTOFIX"})[0] == 400,
       "medium-risk fix can't be automated")
    ok(ui("/api/ui/autofix", {"fix_id": "agent_files_private", "enabled": True})[0] == 400, "automation needs typed AUTOFIX")
    st, r = ui("/api/ui/autofix", {"fix_id": "agent_files_private", "enabled": True, "confirm": "AUTOFIX"})
    ok(st == 200 and r["queued_now"] == 2, "enabling queues the fix on both hosts right away")
    aid, c, rep = agents["SRV-01"]
    cmds = c.call("GET", "/api/agent/poll")["commands"]
    ok(len(cmds) == 1 and cmds[0]["payload"]["action"]["target"] == "agent_files_private", "agent receives the signed auto-fix")
    resp = c.call("POST", "/api/agent/report", rep)
    ok(resp.get("auto_fixes_queued") == [], "no re-queue while one is in flight / within a day")
    audit = ui("/api/ui/audit")[1]
    ok(any(x["actor"] == "auto-policy" for x in audit), "auto actions are audited as auto-policy")
    ok(ui("/api/ui/autofix", {"fix_id": "agent_files_private", "enabled": False})[0] == 200, "automation can be turned off")
    ok(ui("/api/ui/autofix", {"fix_id": "agent_files_private", "enabled": True, "confirm": "AUTOFIX"})[0] == 200, "re-enable for the demo")
    # search + catalog
    st, cat = ui("/api/ui/catalog")
    ok(st == 200 and len(cat["controls"]) == 93 and isinstance(cat["checked"], list) and "AGT-01" in cat["checked"], "catalog route serves 93 controls and what Aegida checks")
    st, r = ui("/api/ui/search?q=" + urllib.parse.quote("unsafe:true type:model"))
    ok(st == 200 and [h["title"] for h in r["groups"].get("model", [])] == ["evil/demo"], "search finds the unsafe model")
    st, r = ui("/api/ui/search?q=" + urllib.parse.quote("scope:lan auth:none"))
    ok(len(r["groups"].get("service", [])) == 1, "search finds the open model API on the LAN")
    st, r = ui("/api/ui/search?q=" + urllib.parse.quote("control:ACC-06"))
    ok(r["groups"].get("agent") and r["groups"].get("control"), "control filter finds failing agents and the control card")
    st, r = ui("/api/ui/search?q=" + urllib.parse.quote("ref:LLM06:2026 type:agent"))
    ok(st == 200 and r["groups"].get("agent"), "ref filter follows the LLM 2025 -> 2026 renumbering")
    st, r = ui("/api/ui/search?q=" + "x" * 5000)
    ok(st == 200 and len(r["q"]) <= 200, "long queries are cut to 200 characters")
    ai = ui("/api/ui/ai-agents")[1]
    ok(any(len(h["inventory"].get("models") or []) == 2 for h in ai["hosts"]), "models ride along in the AI inventory")
    ok(any(c.get("controls") for h in ai["hosts"] for a in h["inventory"]["agents"] for c in a["posture"]["checks"]),
       "posture checks carry control IDs")
    st, net = ui("/api/ui/network")
    ok(st == 200 and [r["ip"] for r in net["routers"]] == ["192.168.1.1"] and net["watching"] == ["SRV-01"],
       "Network tab lists the router once, seen by the host that checks routers")
    print("\nall AI agents end-to-end checks passed")
    if "--serve" in sys.argv:
        print(f"console on http://127.0.0.1:18865  password: {PW}", flush=True)
        proc.wait()
finally:
    if "--serve" not in sys.argv:
        proc.terminate()
