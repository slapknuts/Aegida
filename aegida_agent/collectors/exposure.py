"""Internet exposure through Tailscale Serve / Funnel.

A service bound to 127.0.0.1 looks private to a socket scan, but Funnel can publish it to the
whole internet. This collector asks every tailscaled on the machine what it publishes:
  - the host's own tailscaled (macOS app or Linux service)
  - extra tailscaled instances with their own sockets (e.g. /run/tailscale-site2/tailscaled.sock)
  - Tailscale sidecar containers (image tailscale/tailscale) via `docker exec`

Findings:
  public endpoint          low      (one per URL; baseline makes a NEW public URL stand out)
  public -> dead target    medium   (nothing listens there: any local process that grabs the port gets
                                     served to the internet)
  same app public twice    low      (two front doors to protect)
  tailnet-only endpoint    info
"""
from __future__ import annotations

import glob
import json
import re
import shutil
import time
from pathlib import Path
from urllib.parse import urlparse

import psutil

from ..model import Finding
from ..util import IS_MAC, run

TS_CANDIDATES = ["tailscale", "/usr/bin/tailscale", "/usr/local/bin/tailscale", "/opt/homebrew/bin/tailscale",
                 "/Applications/Tailscale.app/Contents/MacOS/Tailscale"]
DEFAULT_SOCKETS = {"/run/tailscale/tailscaled.sock", "/var/run/tailscale/tailscaled.sock"}
_CACHE: dict = {"ts": 0.0, "endpoints": None}


def _ts_bin() -> str | None:
    for c in TS_CANDIDATES:
        p = shutil.which(c) or (c if Path(c).exists() else None)
        if p:
            return p
    return None


def _json(cmd: list[str], timeout: int = 20):
    out = run(cmd, timeout=timeout).strip()
    if not out or not out.startswith("{"):
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def _instances() -> list[dict]:
    """Each instance: {"node_label", "cmd_prefix"} where cmd_prefix + ["serve","status","--json"] works."""
    out = []
    ts = _ts_bin()
    if ts:
        out.append({"via": "host", "prefix": [ts]})
        for sock in sorted(set(glob.glob("/run/tailscale*/tailscaled.sock") +
                               glob.glob("/var/run/tailscale*/tailscaled.sock")) - DEFAULT_SOCKETS):
            out.append({"via": f"socket {sock}", "prefix": [ts, f"--socket={sock}"]})
    if shutil.which("docker"):
        for line in run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"], timeout=20).splitlines():
            name, _, image = line.partition("\t")
            if "tailscale" in image.lower() and re.fullmatch(r"[A-Za-z0-9_.-]+", name or ""):
                out.append({"via": f"container {name}", "prefix": ["docker", "exec", name, "tailscale"],
                            "container": name})
    return out


def parse_serve_config(cfg: dict, self_dns: str) -> list[dict]:
    """Pure function: ServeConfig JSON -> endpoints. Unit-tested."""
    eps = []
    allow = {k.lower(): bool(v) for k, v in (cfg.get("AllowFunnel") or {}).items()}
    for hostport, web in (cfg.get("Web") or {}).items():
        host, _, port = hostport.rpartition(":")
        for path, h in ((web or {}).get("Handlers") or {}).items():
            target = h.get("Proxy") or (f"file:{h['Path']}" if h.get("Path") else None) or \
                     ("text" if "Text" in h else "?")
            url = f"https://{host}" + ("" if port == "443" else f":{port}") + (path if path != "/" else "")
            eps.append({"url": url, "target": target, "public": allow.get(hostport.lower(), False),
                        "kind": "https"})
    for port, t in (cfg.get("TCP") or {}).items():
        if not t or t.get("HTTPS") or t.get("HTTP"):
            continue   # the Web section describes these
        fwd = t.get("TCPForward")
        if not fwd:
            continue
        host = (t.get("TerminateTLS") or self_dns or "?").rstrip(".")
        eps.append({"url": f"tcp://{host}:{port}", "target": f"tcp://{fwd}",
                    "public": allow.get(f"{host}:{port}".lower(), False), "kind": "tcp",
                    "proxy_protocol": t.get("ProxyProtocol"), "tls_terminated": bool(t.get("TerminateTLS"))})
    return eps


def _target_port(target: str) -> tuple[str, int] | None:
    t = target.replace("https+insecure://", "https://")
    if "://" not in t:
        t = "tcp://" + t
    try:
        u = urlparse(t)
        port = u.port
    except ValueError:
        return None
    if not port:
        return None
    return (u.hostname or "127.0.0.1"), port


def _listening_ports() -> dict[int, str]:
    ports = {}
    try:
        for c in psutil.net_connections(kind="tcp"):
            if c.status == psutil.CONN_LISTEN and c.laddr:
                name = ""
                if c.pid:
                    try:
                        name = psutil.Process(c.pid).name()
                    except psutil.Error:
                        pass
                ports.setdefault(c.laddr.port, name)
    except psutil.AccessDenied:
        if IS_MAC:
            for line in run(["lsof", "-b", "-w", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "cn"], timeout=30).splitlines():
                if line.startswith("c"):
                    cur = line[1:]
                elif line.startswith("n"):
                    p = line.rsplit(":", 1)[-1]
                    if p.isdigit():
                        ports.setdefault(int(p), cur)
    return ports


def endpoints(max_age: float = 60.0) -> list[dict]:
    """All Serve/Funnel endpoints on this machine (cached briefly; the vuln collector reuses this)."""
    if _CACHE["endpoints"] is not None and time.time() - _CACHE["ts"] < max_age:
        return _CACHE["endpoints"]
    eps: list[dict] = []
    for inst in _instances():
        cfg = _json(inst["prefix"] + ["serve", "status", "--json"])
        st = _json(inst["prefix"] + ["status", "--json"]) or {}
        self_dns = ((st.get("Self") or {}).get("DNSName") or "").rstrip(".")
        node = self_dns.split(".")[0] if self_dns else inst["via"]
        for e in parse_serve_config(cfg or {}, self_dns):
            e.update({"node": node, "via": inst["via"]})
            eps.append(e)
    _CACHE.update(ts=time.time(), endpoints=eps)
    return eps


def public_local_ports() -> set[int]:
    """Local ports that the internet can reach through Funnel."""
    out = set()
    for e in endpoints():
        if e["public"]:
            tp = _target_port(e["target"])
            if tp and tp[0] in ("127.0.0.1", "localhost", "::1", "0.0.0.0"):
                out.add(tp[1])
    return out


def collect() -> list[Finding]:
    eps = endpoints(max_age=0)
    listening = _listening_ports()
    out: list[Finding] = []
    by_target: dict[str, list[str]] = {}
    for e in eps:
        tp = _target_port(e["target"])
        local = bool(tp and tp[0] in ("127.0.0.1", "localhost", "::1", "0.0.0.0"))
        alive = (tp[1] in listening) if local else None
        proc = listening.get(tp[1]) if local and tp else None
        ev = {"url": e["url"], "target": e["target"], "node": e["node"], "via": e["via"],
              "public": e["public"], "target_listening": alive, "target_process": proc}
        if e.get("kind") == "tcp":
            ev.update({"proxy_protocol": e.get("proxy_protocol"), "tls_terminated": e.get("tls_terminated")})
        if e["public"]:
            if local:
                by_target.setdefault(f"{tp[0]}:{tp[1]}", []).append(e["url"])
            if alive is False:
                out.append(Finding("exposure", f"dead_public:{e['url']}",
                                   f"Public URL {e['url']} points at {e['target']}, where nothing is listening",
                                   "medium", "confirmed",
                                   {**ev, "why": "Any local process that starts listening on that port is "
                                                 "served to the whole internet.",
                                    "fix": f"Turn off the Funnel ({e['via']}) or start the intended app."},
                                   mitre=["T1133"]))
            else:
                out.append(Finding("exposure", f"public:{e['url']}",
                                   f"Public on the internet: {e['url']} -> {e['target']}"
                                   + (f" ({proc})" if proc else ""),
                                   "low", "confirmed",
                                   {**ev, "note": "Expected if you meant to publish this. A NEW one after "
                                                  "baseline means something was published since."},
                                   mitre=["T1133"]))
        else:
            out.append(Finding("exposure", f"tailnet:{e['url']}",
                               f"Tailnet-only: {e['url']} -> {e['target']}", "info", "confirmed", ev))
    for tgt, urls in by_target.items():
        if len(urls) > 1:
            out.append(Finding("exposure", f"dup_public:{tgt}",
                               f"{tgt} is public under {len(urls)} URLs", "low", "confirmed",
                               {"target": tgt, "urls": sorted(urls),
                                "fix": "Keep one public URL; every extra one is another front door to protect."}))
    return out
