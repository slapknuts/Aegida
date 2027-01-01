"""AI services on this host's own networks: model APIs, chat UIs, MCP over HTTP. OFF by default.

Turn on per host: `sudo aegida-agent netscan --enable` (writes "ai_netscan": {"enabled": true} to agent.json).
The console can't turn it on; that keeps the console's closed command set.

What it does, and nothing more:
  * targets: this host's own private IPv4 subnets (a network bigger than /24 is clipped to the host's /24) and
    online Tailscale peers. Never the whole 100.64.0.0/10, never public addresses, never this host itself.
  * ports: a short fixed list of AI service ports (PORTS), TCP connect with a 0.5 s timeout, rate-limited.
  * per open port: at most three harmless GETs (/api/tags, /v1/models, /) and one header-only GET for MCP.
    No POST, no prompts, no logins, no payloads. Each scan is time-boxed.

Layers: targets() and fingerprint() are pure and unit-tested; scan() is the live part.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .model import Finding

PORTS = {11434: "Ollama", 1234: "LM Studio", 8000: "vLLM / OpenAI-compatible", 8080: "Open WebUI / llama.cpp",
         3000: "Open WebUI / Flowise", 3001: "AnythingLLM", 4000: "LiteLLM", 5678: "n8n", 7860: "Gradio / Langflow",
         8188: "ComfyUI"}
DEFAULTS = {"enabled": False, "max_hosts": 1024, "rate": 50, "lan": True, "tailnet": True, "max_seconds": 120}
SKIP_IFACE = re.compile(r"^(lo|docker|br-|veth|virbr|cni|flannel|cali|vmnet|vboxnet|bridge|awdl|llw|anpi|ap\d|gif|stf)")
TITLES = [("open webui", "Open WebUI", "login"), ("anythingllm", "AnythingLLM", "login"), ("flowise", "Flowise", "login"),
          ("langflow", "Langflow", "login"), ("n8n", "n8n", "login"), ("comfyui", "ComfyUI", "none"),
          ("gradio", "Gradio app", "none"), ("litellm", "LiteLLM", "unknown"), ("lm studio", "LM Studio", "none"),
          ("llama.cpp", "llama.cpp server", "none"), ("text-generation-webui", "text-generation-webui", "none")]
MODEL_APIS = {"Ollama", "OpenAI-compatible API"}
_LAST: dict = {"res": None}


def config(cfg: dict | None) -> dict:
    c = dict(DEFAULTS)
    c.update((cfg or {}).get("ai_netscan") or {})
    c["max_hosts"] = max(1, min(4096, int(c.get("max_hosts") or 1024)))
    c["rate"] = max(1, min(200, int(c.get("rate") or 50)))
    c["max_seconds"] = max(10, min(600, int(c.get("max_seconds") or 120)))
    return c


# targets --------------------------------------------------------------------------------------------------------
def targets(ifaces: list[dict], peers: list[dict], cfg: dict | None = None) -> tuple[list[dict], list[str]]:
    """ifaces: [{'name', 'ip', 'netmask'}]; peers: [{'ip', 'name'}] (online Tailscale peers).
    Returns ([{'ip', 'scope', 'name'}], notes)."""
    c = {**DEFAULTS, **(cfg or {})}
    own = {i["ip"] for i in ifaces}
    out: dict[str, dict] = {}
    notes: list[str] = []
    if c.get("lan", True):
        for i in ifaces:
            if SKIP_IFACE.match(i.get("name") or ""):
                continue
            try:
                ip = ipaddress.ip_address(i["ip"])
                net = ipaddress.ip_network(f"{i['ip']}/{i.get('netmask') or '255.255.255.255'}", strict=False)
            except ValueError:
                continue
            if ip.version != 4 or not ip.is_private or ip.is_loopback or ip.is_link_local:
                continue
            if ip in ipaddress.ip_network("100.64.0.0/10"):
                continue                                   # Tailscale address: peers come from tailscale status
            if net.prefixlen < 24:
                notes.append(f"{net} is bigger than /24; only {i['ip']}'s /24 is scanned")
                net = ipaddress.ip_network(f"{i['ip']}/24", strict=False)
            for h in net.hosts():
                s = str(h)
                if s not in own:
                    out.setdefault(s, {"ip": s, "scope": "lan", "name": ""})
    if c.get("tailnet", True):
        for p in peers:
            try:
                ip = ipaddress.ip_address(p["ip"])
            except (ValueError, KeyError):
                continue
            if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10") and p["ip"] not in own:
                out[p["ip"]] = {"ip": p["ip"], "scope": "tailnet", "name": p.get("name") or ""}
    hosts = sorted(out.values(), key=lambda h: (h["scope"] != "tailnet", ipaddress.ip_address(h["ip"])))
    if len(hosts) > c["max_hosts"]:
        notes.append(f"{len(hosts)} hosts; only the first {c['max_hosts']} are scanned (max_hosts)")
        hosts = hosts[:c["max_hosts"]]
    return hosts, notes


# fingerprint ----------------------------------------------------------------------------------------------------
def fingerprint(port: int, probes: dict) -> dict | None:
    """probes: {'/api/tags': (status, headers, body), '/v1/models': ..., '/': ..., '/mcp': ...} (any subset).
    Returns {'product', 'auth', 'models', 'detail'} or None when nothing AI-like answered."""
    def get(path):
        r = probes.get(path)
        return (r[0], {k.lower(): v for k, v in (r[1] or {}).items()}, r[2] or b"") if r else (None, {}, b"")

    def js(body):
        try:
            return json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            return None

    st, _h, body = get("/api/tags")
    if st == 200:
        j = js(body)
        if isinstance(j, dict) and isinstance(j.get("models"), list):
            return {"product": "Ollama", "auth": "none",
                    "models": [str(m.get("name"))[:80] for m in j["models"] if isinstance(m, dict)][:30],
                    "detail": "GET /api/tags answered without authentication"}
    st, _h, body = get("/v1/models")
    if st == 200:
        j = js(body)
        if isinstance(j, dict) and isinstance(j.get("data"), list):
            return {"product": "OpenAI-compatible API", "auth": "none",
                    "models": [str(m.get("id"))[:80] for m in j["data"] if isinstance(m, dict)][:30],
                    "detail": f"GET /v1/models answered without authentication ({PORTS.get(port, 'unknown')} port)"}
    v1_auth = st in (401, 403)
    st, h, _b = get("/mcp")
    if st and "text/event-stream" in h.get("content-type", ""):
        return {"product": "MCP server (HTTP)", "auth": "none" if st == 200 else "login", "models": [],
                "detail": f"/mcp or /sse answered with an event stream (HTTP {st})"}
    if st in (401, 403) and "mcp" in (h.get("www-authenticate", "") + h.get("mcp-session-id", "")).lower():
        return {"product": "MCP server (HTTP)", "auth": "login", "models": [], "detail": "MCP endpoint asks for auth"}
    st, h, body = get("/")
    if st:
        low = body[:65536].decode("utf-8", "replace").lower()
        title = re.search(r"<title>([^<]{0,120})</title>", low)
        hay = (title.group(1) if title else "") + " " + low[:20000] + " " + h.get("server", "").lower()
        for needle, product, auth in TITLES:
            if needle in hay:
                if st in (401, 403):
                    auth = "login"
                return {"product": product, "auth": auth, "models": [],
                        "detail": f"GET / looks like {product} (HTTP {st})"}
        if "ollama is running" in low:
            return {"product": "Ollama", "auth": "unknown", "models": [], "detail": "GET / says Ollama is running"}
    if v1_auth:
        return {"product": "OpenAI-compatible API", "auth": "login", "models": [],
                "detail": "GET /v1/models asks for an API key"}
    return None


# live -----------------------------------------------------------------------------------------------------------
def _ifaces() -> list[dict]:  # pragma: no cover - live
    import psutil
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if a.family == socket.AF_INET and a.netmask:
                out.append({"name": name, "ip": a.address, "netmask": a.netmask})
    return out


def _peers() -> list[dict]:  # pragma: no cover - live
    import shutil
    import subprocess
    mac_cli = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
    exe = shutil.which("tailscale") or (mac_cli if os.path.exists(mac_cli) else None)
    if not exe:
        return []
    try:
        r = subprocess.run([exe, "status", "--json"], capture_output=True, text=True, timeout=10)
        st = json.loads(r.stdout or "{}")
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    out = []
    for p in (st.get("Peer") or {}).values():
        if not p.get("Online"):
            continue
        name = (p.get("DNSName") or p.get("HostName") or "").rstrip(".")
        for ip in p.get("TailscaleIPs") or []:
            if ":" not in ip:
                out.append({"ip": ip, "name": name})
    return out


class _Rate:
    def __init__(self, per_sec: int):
        self.gap, self.next, self.lock = 1.0 / per_sec, time.monotonic(), threading.Lock()

    def wait(self):
        with self.lock:
            now = time.monotonic()
            t = max(now, self.next)
            self.next = t + self.gap
        time.sleep(max(0.0, t - now))


def _open(ip: str, port: int, timeout=0.5) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _get(ip: str, port: int, path: str, headers_only=False, timeout=2.0):
    c = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        hdrs = {"User-Agent": "aegida-ai-netscan", "Accept": "text/event-stream" if headers_only else "*/*"}
        c.request("GET", path, headers=hdrs)
        r = c.getresponse()
        body = b"" if headers_only else r.read(65536)
        return r.status, dict(r.getheaders()), body
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        c.close()


def probe(ip: str, port: int) -> dict | None:
    probes = {}
    for path in ("/api/tags", "/v1/models"):
        r = _get(ip, port, path)
        if r:
            probes[path] = r
            fp = fingerprint(port, probes)
            if fp and fp["auth"] == "none":
                return fp
    r = _get(ip, port, "/mcp", headers_only=True)
    if r:
        probes["/mcp"] = r
    r = _get(ip, port, "/")
    if r:
        probes["/"] = r
    return fingerprint(port, probes)


def _rdns(ip: str) -> str:
    box: list = []
    t = threading.Thread(target=lambda: box.append(socket.gethostbyaddr(ip)[0]), daemon=True)
    t.start()
    t.join(1.0)
    return box[0] if box else ""


def scan(cfg: dict | None = None, hosts: list[dict] | None = None, ports: list[int] | None = None) -> dict:
    """Live scan. `hosts`/`ports` are for tests (stand-in servers on 127.0.0.1); normally both come from config."""
    c = config(cfg)
    t0 = time.time()
    notes: list[str] = []
    if hosts is None:
        hosts, notes = targets(_ifaces(), _peers() if c["tailnet"] else [], c)
    ports = ports or sorted(PORTS)
    rate = _Rate(c["rate"])
    found: list[dict] = []
    lock = threading.Lock()
    attempts = {"n": 0}
    stopped = {"why": ""}

    def one(h, port):
        if time.time() - t0 > c["max_seconds"]:
            stopped["why"] = "time budget"
            return
        rate.wait()
        with lock:
            attempts["n"] += 1
        if not _open(h["ip"], port):
            return
        fp = probe(h["ip"], port)
        if fp:
            with lock:
                found.append({**fp, "ip": h["ip"], "port": port, "scope": h["scope"], "name": h.get("name") or ""})

    with ThreadPoolExecutor(max_workers=32) as ex:
        for h in hosts:
            for p in ports:
                ex.submit(one, h, p)
    for f in found:
        if not f["name"]:
            f["name"] = _rdns(f["ip"])
    found.sort(key=lambda f: (f["auth"] != "none", f["scope"] != "lan", f["ip"], f["port"]))
    res = {"services": found[:500],
           "stats": {"hosts": len(hosts), "ports": ports, "attempts": attempts["n"], "found": len(found),
                     "seconds": round(time.time() - t0, 1), "stopped": stopped["why"] or None, "notes": notes,
                     "at": time.time()}}
    _LAST["res"] = res
    return res


def last() -> dict:
    return _LAST["res"] or {"services": [], "stats": {"enabled": False}}


def findings(res: dict) -> list[Finding]:
    out = []
    for s in res.get("services") or []:
        where = f"{s['ip']}:{s['port']}" + (f" ({s['name']})" if s.get("name") else "")
        if s["auth"] != "none":
            continue
        if s["product"] in MODEL_APIS or s["product"].startswith("MCP"):
            sev = "high" if s["scope"] == "lan" else "medium"
            out.append(Finding(
                "ai_net", f"open_model_api:{s['ip']}:{s['port']}",
                f"{s['product']} open to the {s['scope']} without a login: {where}", sev, "confirmed",
                {"ip": s["ip"], "port": s["port"], "scope": s["scope"], "name": s.get("name"), "product": s["product"],
                 "models": s.get("models"), "detail": s.get("detail"),
                 "why": "Anyone who can reach this address can use the models (or tools) on it, read what they "
                        "answer and run up its compute. Bind it to 127.0.0.1 or the tailnet only, or put a "
                        "login/API key in front of it."},
                mitre=["AML.T0040", "AML.T0034"]))
        else:
            out.append(Finding(
                "ai_net", f"ai_service:{s['ip']}:{s['port']}",
                f"{s['product']} reachable without a login on the {s['scope']}: {where}", "medium", "likely",
                {"ip": s["ip"], "port": s["port"], "scope": s["scope"], "name": s.get("name"),
                 "product": s["product"], "detail": s.get("detail")},
                mitre=["AML.T0040"]))
    return out


def collect(cfg: dict | None = None) -> list[Finding]:  # pragma: no cover - live
    c = config(cfg)
    if not c["enabled"]:
        _LAST["res"] = {"services": [], "stats": {"enabled": False}}
        return []
    return findings(scan(cfg))
