"""Defenses for local AI agents (Ollama, Claude Desktop/Code, Cursor, BUFU3-style orchestrators).

The realistic attack on an AI agent is not a magic packet. It's:
  1. Indirect prompt injection - text planted in a file/web page/email the agent reads,
     often hidden (Unicode tag characters, zero-width chars, HTML comments, invisible CSS).
  2. Tool/config hijack - a new or modified MCP server / agent config that gives an attacker
     a shell, or an unpinned `npx some-package` that changes under you.
  3. Exposed model servers - Ollama/Open WebUI/ComfyUI bound to 0.0.0.0 with no auth.
  4. Exfiltration channels in agent output - markdown images/links that carry data in the URL.

This collector looks for all four. Pattern matches are heuristic and marked so.
"""
from __future__ import annotations

import json
import os
import re
import socket
from pathlib import Path

from ..model import Finding, SuggestedAction
from ..util import IS_MAC, home_dirs, read_text, run, sha256_file, walk_files

TEXT_EXT = {".md", ".txt", ".html", ".htm", ".json", ".yaml", ".yml", ".csv", ".xml", ".rst",
            ".py", ".js", ".ts", ".sh", ".toml", ".ini", ".cfg", ".eml", ".svg", ".ipynb"}
MAX_TEXT = 2 * 1024 * 1024

# The prompt-injection patterns and scan_text() live in ..injection, shared with the web-log collector, the
# console's request validation and agent-report tagging. Re-exported here so existing imports keep working.
from ..injection import (BIDI, CREDS, HIDDEN_HTML, INJECTION, TAG_CHARS, TRUSTED_INSTALLERS,  # noqa: E402,F401
                         ZERO_WIDTH, decode_tag_chars, scan_text)


def _injection_scan(roots: list[Path]) -> list[Finding]:
    out = []
    for p in walk_files(roots, max_depth=5, max_files=30000):
        if p.suffix.lower() not in TEXT_EXT:
            continue
        try:
            if p.stat().st_size > MAX_TEXT:
                continue
        except OSError:
            continue
        reasons, snippets = scan_text(read_text(p, MAX_TEXT))
        if not reasons:
            continue
        strong = any(k in r for r in reasons for k in ("tag characters", "hidden HTML", "exfil", "credential"))
        sev = "high" if strong else ("medium" if len(reasons) >= 2 else "low")
        out.append(Finding("ai_guard", f"injection:{p}", f"Possible prompt injection in {p.name}",
                           sev, "likely" if strong else "heuristic",
                           {"path": str(p), "reasons": reasons, "snippets": snippets,
                            "sha256": sha256_file(p)},
                           mitre=["AML.T0051.001"],
                           action=SuggestedAction("quarantine_file", str(p), expect_sha256=sha256_file(p))))
    return out


# ------------------------------------------------------------------ agent / MCP configs
def _mcp_config_paths() -> list[Path]:
    paths = []
    for h in home_dirs():
        paths += [h / "Library/Application Support/Claude/claude_desktop_config.json",
                  h / ".config/Claude/claude_desktop_config.json",
                  h / ".claude.json", h / ".claude/settings.json", h / ".cursor/mcp.json",
                  h / ".codeium/windsurf/mcp_config.json", h / ".config/zed/settings.json",
                  h / ".continue/config.json", h / ".vscode/mcp.json"]
    return [p for p in paths if p.exists()]


SECRETY = re.compile(r"(sk-[A-Za-z0-9_\-]{20,}|ghp_[A-Za-z0-9]{30,}|xox[bp]-[A-Za-z0-9\-]{20,}|"
                     r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|sk-ant-[A-Za-z0-9_\-]{20,})")
SHELLY = re.compile(r"(server-shell|shell-server|mcp-shell|terminal|exec|commands?|desktop-commander|"
                    r"filesystem)", re.I)


def _walk_servers(obj, found: dict):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("mcpServers", "mcp_servers", "servers", "context_servers") and isinstance(v, dict):
                for name, cfg in v.items():
                    if isinstance(cfg, dict):
                        found[name] = cfg
            else:
                _walk_servers(v, found)
    elif isinstance(obj, list):
        for v in obj:
            _walk_servers(v, found)


def _mcp_audit() -> list[Finding]:
    out = []
    for cfg_path in _mcp_config_paths():
        raw = read_text(cfg_path)
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue
        servers: dict = {}
        _walk_servers(data, servers)
        for name, cfg in servers.items():
            cmd = cfg.get("command", "")
            args = [str(a) for a in cfg.get("args", [])]
            url = cfg.get("url") or cfg.get("serverUrl") or ""
            full = " ".join([cmd] + args)
            reasons = []
            if cmd in ("npx", "bunx", "uvx", "pnpx") or "npx" in cmd:
                pkgs = [a for a in args if not a.startswith("-")]
                if pkgs and "@" not in pkgs[0].lstrip("@"):
                    reasons.append(f"unpinned package via {cmd}: {pkgs[0]} (can change under you)")
            if SHELLY.search(name + " " + full):
                reasons.append("server grants shell/filesystem capability")
            if url and url.startswith("http://") and not re.match(r"http://(127\.|localhost)", url):
                reasons.append("remote MCP over plain HTTP")
            env = cfg.get("env") or {}
            leaked = [k for k, v in env.items() if SECRETY.search(str(v))]
            if leaked:
                reasons.append(f"plaintext secrets in config env: {', '.join(leaked)}")
            if "filesystem" in full and any(a in ("/", str(Path.home()), "~") for a in args):
                reasons.append("filesystem server scoped to / or entire home directory")
            sev = "medium" if len(reasons) >= 2 else ("low" if reasons else "info")
            out.append(Finding("ai_guard", f"mcp:{cfg_path}:{name}",
                               f"MCP server '{name}' in {cfg_path.name}", sev, "heuristic",
                               # evidence deliberately excludes env *values* (never ship secrets to the console)
                               {"config": str(cfg_path), "server": name, "command": full[:500],
                                "url": url, "env_keys": sorted(env.keys()), "reasons": reasons,
                                "config_sha256": sha256_file(cfg_path)},
                               mitre=["AML.T0010"]))
    return out


# ------------------------------------------------------------------ exposed model servers
def _lan_ips() -> list[str]:
    ips = set()
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET and not a.address.startswith("127."):
                    ips.add(a.address)
    except Exception:
        pass
    return sorted(ips)


def _reachable(ip: str, port: int, path: str = "/") -> str | None:
    buf = b""
    try:
        with socket.create_connection((ip, port), timeout=1.5) as s:
            s.sendall(f"GET {path} HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            while len(buf) < 4096:
                chunk = s.recv(4096 - len(buf))
                if not chunk:
                    break
                buf += chunk
    except OSError:
        pass
    return buf.decode(errors="replace") if buf else None


def _identify(resp: str, label: str) -> tuple[str, str]:
    """Decide what actually answered. A web app that returns its HTML page (200) for any path is not a model
    API: '/v1/models' -> 200 text/html is e.g. Open WebUI's page, not llama.cpp."""
    head, _, body = resp.partition("\r\n\r\n")
    ctype = ""
    for line in head.split("\r\n")[1:]:
        k, _, v = line.partition(":")
        if k.strip().lower() == "content-type":
            ctype = v.strip().lower()
    if "html" in ctype or body.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        if "open webui" in body.lower() or "open-webui" in body.lower():
            return "Open WebUI", "app"
        return "web app", "app"
    if label in ("llama.cpp server", "LM Studio") and not ("json" in ctype and '"data"' in body):
        return "web service", "app"
    return label, "model"


def _exposed_model_servers() -> list[Finding]:
    out = []
    checks = [(11434, "/api/tags", "Ollama"), (3000, "/", "Open WebUI?"), (7860, "/", "Gradio"),
              (8188, "/", "ComfyUI"), (1234, "/v1/models", "LM Studio"), (8080, "/v1/models", "llama.cpp server")]
    for ip in _lan_ips():
        for port, path, label in checks:
            resp = _reachable(ip, port, path)
            if resp and resp.startswith("HTTP/"):
                ok = " 200 " in resp.split("\r\n", 1)[0]
                if label == "Ollama" and not ok:
                    continue
                if port in (3000, 7860, 8188, 8080) and label.endswith("?") and not ok:
                    continue
                if not ok and label != "Ollama":
                    continue
                what, kind = _identify(resp, label) if label != "Ollama" else (label, "model")
                if kind == "model":
                    title = f"{what} reachable on LAN address {ip}:{port}"
                    sev = "critical" if label == "Ollama" else "high"
                    fix = ("bind to 127.0.0.1 (Ollama: OLLAMA_HOST=127.0.0.1:11434; llama.cpp: --host 127.0.0.1) "
                           "or put an authenticating reverse proxy in front")
                else:
                    title = f"{what} on port {port} listens on {ip} (not just localhost)"
                    sev = "medium"
                    fix = ("it has its own login, but nothing besides your proxy should reach it directly: bind it "
                           "to 127.0.0.1 if Tailscale Serve/your proxy uses 127.0.0.1 (Open WebUI: HOST=127.0.0.1)")
                out.append(Finding("ai_guard", f"exposed_model:{ip}:{port}", title, sev, "confirmed",
                                   {"ip": ip, "port": port, "probe": path, "status_line": resp.split("\r\n", 1)[0],
                                    "identified_as": what, "fix": fix},
                                   mitre=["T1133", "AML.T0049"] if kind == "model" else ["T1133"]))
    env_host = os.environ.get("OLLAMA_HOST", "")
    if IS_MAC:
        env_host = env_host or run(["launchctl", "getenv", "OLLAMA_HOST"], timeout=5).strip()
    if env_host.startswith(("0.0.0.0", "::", "[::]")):
        out.append(Finding("ai_guard", "ollama_host_env", f"OLLAMA_HOST is set to {env_host}",
                           "high", "confirmed", {"OLLAMA_HOST": env_host}, mitre=["T1133"]))
    return out


def default_roots() -> list[Path]:
    roots = []
    for h in home_dirs():
        roots += [h / "Downloads", h / "Documents", h / "Desktop"]
    return roots


def collect(roots: list[Path] | None = None) -> list[Finding]:
    return (_injection_scan(roots or default_roots()) + _mcp_audit() + _exposed_model_servers())
