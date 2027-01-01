"""AI agent inventory: every AI agent / model server / tool on this host, what it connects to, and its
security posture, scored against the OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10) and the
OWASP Top 10 for LLM Applications 2025 (LLM01-LLM10).

Two layers, so the logic is testable without a live machine:
  gather()            -> Snapshot: raw facts (processes, sockets, containers, MCP configs, Tailscale publishing)
  build(snapshot)     -> inventory dict: agents + edges + posture (pure function, unit-tested)

What is never collected: secret VALUES. Environment variables and MCP config env are reduced to names
("OPENAI_API_KEY is set"); URLs lose any user:password@ and query string; command lines have secret-looking
arguments replaced with [redacted]. The inventory is sent to the console, so nothing in it may be a secret.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import controls_map
from .model import Finding

# ----------------------------------------------------------------------------------------------- catalog
# (label, kind, matcher on the joined lower-case command line / exe, built-in authentication)
#   kind: model_server | chat_ui | orchestrator | coding_agent | desktop_agent | mcp_server | ai_app
#   auth: "none" (no auth at all), "login" (has its own user login), "unknown"
SIGNATURES = [
    ("Ollama", "model_server", re.compile(r"(^|/)ollama(\.exe)?\s+serve\b|/ollama\.app/contents/(macos|resources)/ollama\b(?!.*runner)"), "none"),
    ("llama.cpp server", "model_server", re.compile(r"(^|/)llama-server\b|llama_cpp\.server"), "none"),
    ("vLLM", "model_server", re.compile(r"\bvllm\b.*\bserve\b|vllm\.entrypoints"), "none"),
    ("LM Studio", "model_server", re.compile(r"lm studio\.app/contents/macos/lm studio$|(^|/)lms\s+server"), "none"),
    ("text-generation-inference", "model_server", re.compile(r"text-generation-launcher|text-generation-router"), "none"),
    ("MemPalace", "memory_system", re.compile(r"(^|/|\s|-m\s)mempalace\b"), "n/a"),
    ("Open WebUI", "chat_ui", re.compile(r"open_webui|open-webui"), "login"),
    ("AnythingLLM", "chat_ui", re.compile(r"anythingllm"), "login"),
    ("LiteLLM proxy", "orchestrator", re.compile(r"\blitellm\b"), "unknown"),
    ("Flowise", "orchestrator", re.compile(r"\bflowise\b"), "login"),
    ("Langflow", "orchestrator", re.compile(r"\blangflow\b"), "login"),
    ("n8n", "orchestrator", re.compile(r"(^|/)n8n\b"), "login"),
    ("Claude Desktop", "desktop_agent", re.compile(r"/claude\.app/contents/macos/claude\b|(^|/)claude-desktop\b"), "n/a"),
    ("Claude Code", "coding_agent", re.compile(r"@anthropic-ai/claude-code|^(?!.*\.app/)(.*/)?claude(\s|$)"), "n/a"),
    ("Cursor", "coding_agent", re.compile(r"/cursor\.app/contents/macos/cursor$|(^|/)cursor(\s|$)"), "n/a"),
    ("Codex CLI", "coding_agent", re.compile(r"@openai/codex|(^|/)codex(\s|$)"), "n/a"),
    ("Gemini CLI", "coding_agent", re.compile(r"@google/gemini-cli|(^|/)gemini(\s|$)"), "n/a"),
    ("aider", "coding_agent", re.compile(r"(^|/)aider(\s|$)"), "n/a"),
    ("goose", "coding_agent", re.compile(r"(^|/)goose\s+(session|run)"), "n/a"),
]
MCP_PROC = re.compile(r"@modelcontextprotocol/|mcp-server|server-[a-z-]+-mcp|\bfastmcp\b|[-_/]mcp(\b|_server)", re.I)
INTERPRETERS = re.compile(r"^(python[0-9.]*|python|node|nodejs|bun|deno|ruby|java|uvicorn|gunicorn|hypercorn)$", re.I)
AI_WORDS = re.compile(r"(ollama|llm|gpt|chat|agent|\bask\b|ask[._-]|rag|langchain|llama|model|copilot|assistant|prompt)", re.I)
IMAGE_SIGS = [
    ("Open WebUI", "chat_ui", "open-webui", "login"), ("Ollama", "model_server", "ollama/ollama", "none"),
    ("LiteLLM proxy", "orchestrator", "litellm", "unknown"), ("Flowise", "orchestrator", "flowise", "login"),
    ("Langflow", "orchestrator", "langflow", "login"), ("n8n", "orchestrator", "n8n", "login"),
    ("AnythingLLM", "chat_ui", "anythingllm", "login"), ("vLLM", "model_server", "vllm", "none"),
    ("text-generation-inference", "model_server", "text-generation-inference", "none"),
    ("llama.cpp server", "model_server", "llama.cpp", "none"),
]
MODEL_PORTS = {11434: "Ollama API", 1234: "LM Studio API", 8000: "vLLM / OpenAI-compatible API",
               8080: "llama.cpp / web app", 4000: "LiteLLM proxy"}
PORT_LABELS = {443: "HTTPS", 80: "HTTP (plaintext)", 22: "SSH", 53: "DNS", 5432: "PostgreSQL", 3306: "MySQL",
               6379: "Redis", 27017: "MongoDB", 6333: "Qdrant", 8443: "HTTPS (alt)", **MODEL_PORTS}
MCP_CLIENT_CONFIGS = [  # (relative path in a home dir, client agent label)
    ("Library/Application Support/Claude/claude_desktop_config.json", "Claude Desktop"),
    (".config/Claude/claude_desktop_config.json", "Claude Desktop"),
    (".claude.json", "Claude Code"), (".claude/settings.json", "Claude Code"),
    (".cursor/mcp.json", "Cursor"), (".codeium/windsurf/mcp_config.json", "Windsurf"),
    (".config/zed/settings.json", "Zed"), (".continue/config.json", "Continue"), (".vscode/mcp.json", "VS Code"),
]
TOOL_CAPS = [  # capability, pattern over server name + command + url
    ("shell", re.compile(r"shell|terminal|\bexec\b|command|desktop-commander|iterm|applescript|osascript", re.I)),
    ("filesystem", re.compile(r"filesystem|\bfs\b|file-?system|files?\b", re.I)),
    ("browser", re.compile(r"puppeteer|playwright|browser|chrome|selenium", re.I)),
    ("web", re.compile(r"\bfetch\b|web|http|search|brave|tavily|exa\b|firecrawl|scrape", re.I)),
    ("code_host", re.compile(r"github|gitlab|bitbucket|\bgit\b", re.I)),
    ("database", re.compile(r"postgres|sqlite|mysql|mongo|redis|supabase|database|\bsql\b", re.I)),
    ("messaging", re.compile(r"slack|gmail|email|mail|discord|telegram|teams|twilio|sms", re.I)),
    ("cloud", re.compile(r"\baws\b|gcp|azure|kubernetes|kubectl|docker|terraform|cloudflare", re.I)),
    ("memory", re.compile(r"memory|knowledge|notes|notion|obsidian", re.I)),
]
SECRET_VALUE = re.compile(r"(sk-[A-Za-z0-9_\-]{16,}|sk-ant-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|"
                          r"xox[bpa]-[A-Za-z0-9\-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|glpat-[A-Za-z0-9_\-]{16,}|"
                          r"eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}\.)")
SECRET_NAME = re.compile(r"(key|token|secret|password|passwd|pwd|credential|auth|cookie|session)", re.I)
URL_NAME = re.compile(r"(_HOST|_URL|_BASE|_BASE_URL|_ENDPOINT|_API_BASE)$", re.I)
SECRET_FLAG = re.compile(r"^--?(api[-_]?key|token|secret|password|passwd|auth|key)$", re.I)

TAILNET4 = ipaddress.ip_network("100.64.0.0/10")
TAILNET6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
CONTAINER_NETS = [ipaddress.ip_network("172.16.0.0/12")]

REFS = {
    "ASI01": "ASI01 Agent Goal Hijack", "ASI02": "ASI02 Tool Misuse & Exploitation",
    "ASI03": "ASI03 Identity & Privilege Abuse", "ASI04": "ASI04 Agentic Supply Chain",
    "ASI05": "ASI05 Unexpected Code Execution", "ASI06": "ASI06 Memory & Context Poisoning",
    "ASI07": "ASI07 Insecure Inter-Agent Communication", "ASI08": "ASI08 Cascading Failures",
    "LLM01": "LLM01 Prompt Injection", "LLM02": "LLM02 Sensitive Information Disclosure",
    "LLM03": "LLM03 Supply Chain", "LLM06": "LLM06 Excessive Agency", "LLM10": "LLM10 Unbounded Consumption",
    "AML.T0049": "ATLAS AML.T0049 Exploit Public-Facing Application",
    "AML.T0051": "ATLAS AML.T0051 LLM Prompt Injection", "AML.T0010": "ATLAS AML.T0010 Supply Chain Compromise",
}


# ----------------------------------------------------------------------------------------------- helpers
def scope_of(ip: str) -> str:
    """localhost | all | tailnet | container | lan | internet"""
    ip = (ip or "").split("%")[0]
    if ip in ("0.0.0.0", "::", "*", ""):
        return "all"
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "lan" if ip.endswith(".local") else "internet"
    if a.is_loopback:
        return "localhost"
    if getattr(a, "ipv4_mapped", None):
        return scope_of(str(a.ipv4_mapped))
    if (a.version == 4 and a in TAILNET4) or (a.version == 6 and a in TAILNET6):
        return "tailnet"
    if a.version == 4 and any(a in n for n in CONTAINER_NETS):
        return "container"
    if a.is_private or a.is_link_local:
        return "lan"
    return "internet"


def clean_url(v: str) -> str:
    """Drop credentials and query strings from a URL-ish value; leave other strings alone (short)."""
    v = str(v).strip()
    if "://" in v:
        try:
            p = urlsplit(v)
            netloc = p.hostname or ""
            if p.port:
                netloc += f":{p.port}"
            return urlunsplit((p.scheme, netloc, p.path, "", ""))
        except ValueError:
            return "[unparseable url]"
    return v[:120] if not SECRET_VALUE.search(v) else "[redacted]"


def redact_cmd(args: list[str]) -> list[str]:
    out, hide_next = [], False
    for a in args:
        a = str(a)
        if hide_next:
            out.append("[redacted]")
            hide_next = False
            continue
        if SECRET_FLAG.match(a):
            out.append(a)
            hide_next = True
            continue
        m = re.match(r"^(--?[\w-]+|[A-Z_][A-Z0-9_]*)=(.*)$", a)
        if m and SECRET_NAME.search(m.group(1)):
            out.append(f"{m.group(1)}=[redacted]")
            continue
        if SECRET_VALUE.search(a):
            out.append("[redacted]")
            continue
        out.append(clean_url(a) if "://" in a else a)
    return out


def env_summary(env: dict) -> dict:
    """{"endpoints": {NAME: url-without-creds}, "secrets_set": [NAME...]} - never a secret value."""
    eps, secrets = {}, []
    for k, v in (env or {}).items():
        if not isinstance(k, str):
            continue
        if SECRET_NAME.search(k) and not URL_NAME.search(k):
            if v not in (None, ""):
                secrets.append(k)
        elif URL_NAME.search(k) and v and re.search(r"(ollama|openai|anthropic|llm|model|api|ai|gpt|gemini|mistral|groq)", k, re.I):
            eps[k] = clean_url(v)
    return {"endpoints": eps, "secrets_set": sorted(secrets)}


def tool_caps(text: str) -> list[str]:
    return [c for c, rx in TOOL_CAPS if rx.search(text)]


def _hid(*parts) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:12]


def _project_name(proc: dict) -> str:
    """Readable name for a custom app: project folder + script/module."""
    cmd = proc.get("cmdline") or []
    script, module = None, None
    for i, a in enumerate(cmd[1:], 1):
        if a == "-m" and i + 1 < len(cmd):
            module = cmd[i + 1]
            break
        if a.endswith((".py", ".js", ".mjs", ".ts", ".rb")):
            script = a
            break
    exe = proc.get("exe") or (cmd[0] if cmd else "")
    project = None
    for cand in (script, exe):
        if not cand:
            continue
        parts = Path(cand).parts
        for marker in ("venv", ".venv", "node_modules"):
            if marker in parts:
                idx = parts.index(marker)
                if idx > 0:
                    project = parts[idx - 1]
                    break
        if project:
            break
    if not project and script:
        project = Path(script).parent.name
    if not project and proc.get("cwd") and proc["cwd"] != "/":
        project = Path(proc["cwd"]).name
    what = Path(script).name if script else (module or proc.get("name") or "?")
    return f"{project} ({what})" if project and project not in what else what


# ----------------------------------------------------------------------------------------------- snapshot
@dataclass
class Snapshot:
    hostname: str
    os: str
    host_ips: list[str]
    processes: list[dict]                  # pid ppid name user cmdline exe cwd container env
    connections: list[dict]                # pid status lip lport rip rport
    containers: list[dict] = field(default_factory=list)   # id name image network privileged docker_sock user ports
    mcp_configs: list[dict] = field(default_factory=list)  # path client data(json)
    endpoints: list[dict] = field(default_factory=list)    # Tailscale serve/funnel (exposure.endpoints())
    login_users: list[str] = field(default_factory=list)
    memory: list[dict] = field(default_factory=list)        # memory/context stores (stat_store())
    ollama: dict | None = None                              # {"base", "loaded": [...], "installed": {...}}
    proxies: dict = field(default_factory=dict)             # front-door port -> app port (Caddy reverse_proxy)
    projects: list[dict] = field(default_factory=list)      # agent_roles.analyze_project() for your own AI apps
    palaces: list[dict] = field(default_factory=list)       # MemPalace palaces (structure + counts)
    models: dict | None = None                              # model_discovery.scan(): model files on disk
    network_ai: dict | None = None                          # ai_netscan: AI services found on the host's own networks
    routers: dict | None = None                             # routers.discover(): routers on the LAN (watch-only)
    taken_at: float = field(default_factory=time.time)


# ----------------------------------------------------------------------------------------------- memory & context
# Where agents keep what they remember between sessions. kind:
#   instructions  standing instructions loaded into every session (CLAUDE.md, rules)  -> poisoning target
#   memory        facts the agent saved for later (memory files, MCP memory stores)    -> poisoning target
#   history       past conversations / transcripts                                     -> sensitive data at rest
#   database      an app's chat/RAG database                                           -> sensitive data at rest
#   models        downloaded model weights                                             -> integrity / disk
MEMORY_LOCATIONS = [  # (owner agent, kind, path relative to a home dir)
    ("Claude Code", "instructions", ".claude/CLAUDE.md"),
    ("Claude Code", "memory", ".claude/memory"),
    ("Claude Code", "history", ".claude/projects"),
    ("Claude Code", "history", ".claude/history.jsonl"),
    ("Claude Desktop", "history", "Library/Application Support/Claude/IndexedDB"),
    ("Claude Desktop", "history", "Library/Application Support/Claude/Local Storage"),
    ("Cursor", "instructions", ".cursor/rules"),
    ("Codex CLI", "instructions", ".codex/AGENTS.md"),
    ("Codex CLI", "history", ".codex/sessions"),
    ("Gemini CLI", "instructions", ".gemini/GEMINI.md"),
    ("Ollama", "models", ".ollama/models"),
]
SYSTEM_MEMORY = [("Ollama", "models", "/usr/share/ollama/.ollama/models"), ("Ollama", "models", "/var/lib/ollama/models")]
APP_MEMORY_FILES = re.compile(r"(memory|memories|history|context|conversation|chats?|session|vector|chroma|"
                              r"embedding|faiss|lancedb|knowledge)[^/]*$|\.(sqlite3?|db|duckdb)$", re.I)
SCAN_KINDS = {"instructions", "memory"}
TEXT_SUFFIX = {".md", ".txt", ".json", ".jsonl", ".yaml", ".yml", ".mdc", ""}


def stat_store(owner: str, kind: str, path: str, max_files: int = 5000) -> dict | None:
    """Size/age/permission facts for one memory location, plus a poisoning scan of instruction/memory
    text. Returns reasons only - never file content (it can hold secrets or private conversations)."""
    root = Path(path)
    try:
        st = root.stat()
    except OSError:
        return None
    files, total, newest, oldest = 0, 0, 0.0, 0.0
    other_r = bool(st.st_mode & 0o004)
    other_w = bool(st.st_mode & 0o002)
    group_w = bool(st.st_mode & 0o020)
    poison: list[dict] = []
    scanned = 0
    walker = [root] if root.is_file() else []
    if root.is_dir():
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if not d.startswith(".git")]
            for fn in fns:
                walker.append(Path(dp) / fn)
                if len(walker) >= max_files:
                    break
            if len(walker) >= max_files:
                break
    from .collectors.ai_guard import scan_text
    from .util import sha256_file
    for f in walker:
        try:
            fs = f.lstat()
        except OSError:
            continue
        if fs.st_mode & 0o170000 != 0o100000:
            continue
        files += 1
        total += fs.st_size
        newest = max(newest, fs.st_mtime)
        oldest = fs.st_mtime if not oldest else min(oldest, fs.st_mtime)
        other_r |= bool(fs.st_mode & 0o004)
        other_w |= bool(fs.st_mode & 0o002)
        group_w |= bool(fs.st_mode & 0o020)
        if kind in SCAN_KINDS and scanned < 200 and fs.st_size <= 1_000_000 and f.suffix.lower() in TEXT_SUFFIX:
            scanned += 1
            try:
                reasons, _snippets = scan_text(f.read_text(errors="replace"), trusted_installers=True)
            except OSError:
                continue
            if reasons:
                poison.append({"file": str(f), "reasons": reasons[:4], "sha256": sha256_file(f)})
    return {"owner": owner, "kind": kind, "path": str(root), "is_dir": root.is_dir(), "files": files, "bytes": total,
            "newest": newest or None, "oldest": oldest or None, "other_readable": other_r, "other_writable": other_w,
            "group_writable": group_w, "scanned": scanned, "poisoned": poison, "truncated": len(walker) >= max_files,
            "uid": st.st_uid}


def memory_stores(homes: list[Path] | None = None, extra: list[tuple[str, str, str]] | None = None) -> list[dict]:
    from .util import home_dirs
    out, seen = [], set()
    cands = [(o, k, str(h / rel)) for h in (homes if homes is not None else home_dirs()) for o, k, rel in MEMORY_LOCATIONS]
    cands += SYSTEM_MEMORY + list(extra or [])
    for owner, kind, path in cands:
        if path in seen:
            continue
        seen.add(path)
        st = stat_store(owner, kind, path)
        if st:
            out.append(st)
    return out


def app_memory_candidates(project_dir: str, owner: str) -> list[tuple[str, str, str]]:
    """Files near a custom AI app that look like its memory/history/vector store (depth <= 2)."""
    out = []
    root = Path(project_dir)
    if not root.is_dir() or str(root) in ("/", str(Path.home())):
        return out
    for depth_glob in ("*", "*/*"):
        for f in root.glob(depth_glob):
            if any(part in ("venv", ".venv", "node_modules", ".git", "__pycache__", "site-packages") for part in f.parts):
                continue
            if APP_MEMORY_FILES.search(f.name) and not any(str(f).startswith(o[2] + "/") for o in out):
                kind = "database" if f.suffix.lower() in (".db", ".sqlite", ".sqlite3", ".duckdb") or f.is_dir() else "memory"
                out.append((owner, kind, str(f)))
            if len(out) >= 20:
                return out
    return out


def _project_dir(proc: dict) -> str | None:
    cmd = proc.get("cmdline") or []
    for a in cmd[1:]:
        if a.endswith((".py", ".js", ".mjs", ".ts", ".rb")):
            p = Path(a)
            if not p.is_absolute() and proc.get("cwd"):
                p = Path(proc["cwd"]) / p
            return str(p.parent)
    exe = proc.get("exe") or ""
    parts = Path(exe).parts
    for marker in ("venv", ".venv"):
        if marker in parts:
            return str(Path(*parts[:parts.index(marker)]))
    cwd = proc.get("cwd")
    return cwd if cwd and cwd != "/" else None


def ollama_runtime(bases: list[str]) -> dict | None:  # pragma: no cover - live HTTP
    import urllib.request
    for base in bases:
        try:
            with urllib.request.urlopen(base + "/api/ps", timeout=3) as r:
                ps = json.loads(r.read() or b"{}")
            with urllib.request.urlopen(base + "/api/tags", timeout=3) as r:
                tags = json.loads(r.read() or b"{}")
        except Exception:
            continue
        return ollama_summary(base, ps, tags)
    return None


def ollama_summary(base: str, ps: dict, tags: dict) -> dict:
    loaded = [{"name": m.get("name"), "size": m.get("size"), "size_vram": m.get("size_vram"),
               "context_length": m.get("context_length"), "expires_at": m.get("expires_at"),
               "params": (m.get("details") or {}).get("parameter_size"),
               "quant": (m.get("details") or {}).get("quantization_level")} for m in ps.get("models") or []]
    inst = tags.get("models") or []
    return {"base": base, "loaded": loaded,
            "installed": {"count": len(inst), "bytes": sum(int(m.get("size") or 0) for m in inst),
                          "models": sorted(m.get("name", "") for m in inst)[:50]}}


# ----------------------------------------------------------------------------------------------- MemPalace
# MemPalace (open-source agent memory) files memories as drawers inside rooms inside wings. It keeps them in a
# ChromaDB store with wing/room metadata [VERIFY: metadata key names], or as an exported folder tree
# wing/room/drawer. Only structure, counts and injection-scan reasons are read here, never memory text.
PALACE_CANDIDATES = [".config/mempalace/palace", ".mempalace/palace", ".local/share/mempalace/palace",
                     ".mempalace/exports"]
NOT_WINGS = {"locks", "lock", "tmp", "cache", "__pycache__"}


def _palace_chroma(db: Path, max_docs: int = 20000) -> dict | None:
    import sqlite3
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True, timeout=2)
    except sqlite3.Error:
        return None
    try:   # key names vary by MemPalace version: pick whichever keys name the wing and the room
        keys = [k for (k,) in con.execute("SELECT DISTINCT key FROM embedding_metadata LIMIT 200")]
        wk = next((k for k in keys if k.lower() == "wing"), None) or next((k for k in keys if "wing" in k.lower()), None)
        rk = next((k for k in keys if k.lower() == "room"), None) or next((k for k in keys if "room" in k.lower()), None)
        if not wk:
            con.close()
            return None                                   # a plain vector store, not a palace
        rows = con.execute("SELECT id, key, string_value FROM embedding_metadata WHERE key IN (?, ?)", (wk, rk or wk)).fetchall()
        rows = [(i, "wing" if k == wk else "room", v) for i, k, v in rows]
    except sqlite3.Error:
        con.close()
        return None
    meta: dict = {}
    for rid, k, v in rows:
        meta.setdefault(rid, {})[k] = v
    from .collectors.ai_guard import scan_text
    poisoned = []
    try:
        for rid, doc in con.execute("SELECT id, string_value FROM embedding_metadata WHERE key='chroma:document' LIMIT ?", (max_docs,)):
            reasons, _ = scan_text(doc or "", trusted_installers=True)
            if reasons:
                m = meta.get(rid, {})
                poisoned.append({"drawer": rid, "wing": m.get("wing"), "room": m.get("room"), "reasons": reasons[:3]})
    except sqlite3.Error:
        pass
    con.close()
    wings: dict = {}
    for m in meta.values():
        w = wings.setdefault(m.get("wing") or "(no wing)", {})
        r = m.get("room") or "(no room)"
        w[r] = w.get(r, 0) + 1
    return {"format": "chromadb", "wings": wings, "poisoned": poisoned[:50]}


def _palace_tree(root: Path) -> dict | None:
    wings = {}
    for w in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".") and p.name not in NOT_WINGS)[:60]:
        rooms = {}
        for r in sorted(p for p in w.iterdir() if p.is_dir() and not p.name.startswith("."))[:100]:
            rooms[r.name] = sum(1 for f in r.rglob("*") if f.is_file())
        loose = sum(1 for f in w.iterdir() if f.is_file())
        if loose:
            rooms["(wing files)"] = loose
        if rooms:
            wings[w.name] = rooms
    return {"format": "folders", "wings": wings, "poisoned": []} if wings else None


def mempalace_palaces(homes: list[Path], extra: list[str] = ()) -> list[dict]:
    out, seen = [], set()
    for h in homes:
        cands = [h / c for c in PALACE_CANDIDATES] + [Path(e) for e in extra]
        try:
            cands += [p for p in h.iterdir() if p.is_dir() and "palace" in p.name.lower() and not (p / "bin").is_dir()
                      and p.name not in (".mempalace",)]
        except OSError:
            pass
        for c in cands:
            try:
                c = c.resolve()
            except OSError:
                continue
            if c in seen or not c.is_dir():
                continue
            seen.add(c)
            dbs = list(c.glob("chroma.sqlite3")) + list(c.glob("*/chroma.sqlite3"))
            info = None
            if dbs:
                info = _palace_chroma(dbs[0])
            elif "export" in c.name.lower():
                info = _palace_tree(c)
                if info:
                    info["format"] = "export (snapshot)"
            if not info or not info["wings"]:
                continue
            st = stat_store("MemPalace", "memory", str(c), max_files=20000)
            info.update({"path": str(c), "drawers": sum(sum(r.values()) for r in info["wings"].values()),
                         "rooms": sum(len(r) for r in info["wings"].values()),
                         "bytes": st["bytes"] if st else None, "newest": st["newest"] if st else None,
                         "other_readable": bool(st and st["other_readable"]),
                         "other_writable": bool(st and (st["other_writable"] or st["group_writable"]))})
            out.append(info)
    return out


def parse_proxies(caddyfile: str) -> dict[int, int]:
    """Caddy site blocks 'http://:FD { ... reverse_proxy 127.0.0.1:APP' -> {FD: APP}."""
    out = {}
    for m in re.finditer(r"^http://[^\s{]*:(\d+)\s*\{(.*?)^\}", caddyfile, re.S | re.M):
        rp = re.search(r"reverse_proxy\s+(?:https?://)?(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)", m.group(2))
        if rp:
            out[int(m.group(1))] = int(rp.group(1))
    return out


def gather() -> Snapshot:  # pragma: no cover - touches the live system; build() is what's tested
    import psutil
    from .collectors import exposure
    from .util import IS_LINUX, IS_MAC, home_dirs, read_text, run

    procs = []
    for p in psutil.process_iter(["pid", "ppid", "name", "username", "cmdline", "exe", "create_time"]):
        info = p.info
        cmd = info.get("cmdline") or []
        rec = {"pid": info["pid"], "ppid": info.get("ppid"), "name": info.get("name") or "",
               "user": info.get("username") or "?", "cmdline": cmd, "exe": info.get("exe") or "",
               "started": info.get("create_time")}
        joined = " ".join([rec["exe"]] + cmd).lower()
        interesting = (any(rx.search(joined) for _, _, rx, _ in SIGNATURES) or MCP_PROC.search(joined)
                       or (INTERPRETERS.match(rec["name"]) or INTERPRETERS.match(Path(rec["exe"]).name or "x")))
        if not interesting:
            procs.append(rec)
            continue
        try:
            rec["cwd"] = p.cwd()
        except (psutil.Error, OSError):
            rec["cwd"] = None
        try:
            rec["rss"] = p.memory_info().rss
            rec["threads"] = p.num_threads()
            rec["cpu_s"] = round(sum(p.cpu_times()[:2]), 1)
        except (psutil.Error, OSError):
            pass
        try:   # names only for secrets; URL values only for model endpoints (env_summary)
            rec["env"] = env_summary(p.environ())
        except (psutil.Error, OSError):
            rec["env"] = None
        if IS_LINUX:
            try:
                cg = Path(f"/proc/{info['pid']}/cgroup").read_text()
                m = re.search(r"(?:docker[-/]|/docker/)([0-9a-f]{64})", cg)
                rec["container"] = m.group(1) if m else None
            except OSError:
                rec["container"] = None
        procs.append(rec)

    conns = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status not in (psutil.CONN_LISTEN, psutil.CONN_ESTABLISHED) or not c.laddr:
                continue
            conns.append({"pid": c.pid, "status": "LISTEN" if c.status == psutil.CONN_LISTEN else "ESTABLISHED",
                          "lip": c.laddr.ip, "lport": c.laddr.port,
                          "rip": c.raddr.ip if c.raddr else None, "rport": c.raddr.port if c.raddr else None})
    except psutil.AccessDenied:
        pass

    containers = []
    ids = run(["docker", "ps", "-q", "--no-trunc"], timeout=15).split()
    if ids:
        raw = run(["docker", "inspect"] + ids[:60], timeout=30)
        try:
            for c in json.loads(raw or "[]"):
                hc, cfg = c.get("HostConfig") or {}, c.get("Config") or {}
                containers.append({
                    "id": c.get("Id", ""), "name": (c.get("Name") or "").lstrip("/"), "image": cfg.get("Image", ""),
                    "network": hc.get("NetworkMode"), "privileged": bool(hc.get("Privileged")),
                    "docker_sock": any("docker.sock" in (m.get("Source") or "") for m in c.get("Mounts") or []),
                    "user": cfg.get("User") or "root(default)",
                    "ports": sorted({f"{b.get('HostIp') or '0.0.0.0'}:{b.get('HostPort')}"
                                     for v in ((c.get("NetworkSettings") or {}).get("Ports") or {}).values() if v for b in v}),
                    "env": env_summary(dict(e.split("=", 1) for e in cfg.get("Env") or [] if "=" in e)),
                    "mounts": [{"source": m.get("Source"), "dest": m.get("Destination")} for m in c.get("Mounts") or []],
                })
        except (json.JSONDecodeError, AttributeError):
            pass

    mcp = []
    for h in home_dirs():
        for rel, client in MCP_CLIENT_CONFIGS:
            p = h / rel
            if p.exists():
                try:
                    mcp.append({"path": str(p), "client": client, "data": json.loads(read_text(p))})
                except (json.JSONDecodeError, OSError):
                    mcp.append({"path": str(p), "client": client, "data": None})
    try:
        eps = exposure.endpoints()
    except Exception:
        eps = []
    ips = sorted({a.address.split("%")[0] for addrs in psutil.net_if_addrs().values() for a in addrs
                  if a.family in (socket.AF_INET, socket.AF_INET6) and not a.address.startswith(("127.", "::1", "fe80"))})
    users = [h.name for h in home_dirs()]
    snap = Snapshot(socket.gethostname(), "macOS" if IS_MAC else ("Linux" if IS_LINUX else os.name),
                    ips, procs, conns, containers, mcp, eps, users)
    # memory/context: known agent locations + MCP memory-tool files + AI-container data + custom app stores
    extra: list[tuple[str, str, str]] = []
    for cfg in mcp:
        for t in _mcp_tools(cfg):
            for path in t.get("memory_paths") or []:
                extra.append((cfg["client"], "memory", path))
    for c in containers:
        for label, kind, needle, _ in IMAGE_SIGS:
            if needle in (c.get("image") or "").lower():
                for m in c.get("mounts") or []:
                    if m.get("source") and str(m.get("dest", "")).startswith(("/app/backend/data", "/root/.ollama", "/data")):
                        extra.append((label, "models" if "ollama" in str(m.get("dest")) else "database", m["source"]))
    conns_by_pid: dict = {}
    for c in conns:
        conns_by_pid.setdefault(c.get("pid"), []).append(c)
    for p in procs:
        cl = _classify_proc(p, set(MODEL_PORTS), conns_by_pid) if p.get("cmdline") else None
        if cl and cl[1] == "ai_app":
            d = _project_dir(p)
            if d:
                extra += app_memory_candidates(d, cl[0])
    snap.memory = memory_stores(extra=extra)
    try:
        from . import agent_roles
        running_dirs = []
        for p in procs:
            cl = _classify_proc(p, set(MODEL_PORTS), conns_by_pid) if p.get("cmdline") else None
            if cl and cl[1] == "ai_app" and _project_dir(p):
                running_dirs.append(_project_dir(p))
        snap.projects = agent_roles.discover_projects(home_dirs(), running_dirs)
    except Exception as e:  # analysis of your code must never break the inventory
        snap.projects = [{"error": f"{type(e).__name__}: {e}"}]
    try:
        seen_paths = {m["path"] for m in snap.memory}
        for proj in snap.projects:
            if "error" in proj:
                continue
            for owner, kind, path in app_memory_candidates(proj["path"], proj["project"]):
                if path not in seen_paths and not path.endswith("_old") and "backup" not in path.lower():
                    st = stat_store(owner, kind, path)
                    if st:
                        snap.memory.append(st)
                        seen_paths.add(path)
    except Exception:
        pass
    try:
        snap.palaces = mempalace_palaces(home_dirs())
    except Exception:
        snap.palaces = []
    try:
        from .frontdoor_stats import CADDYFILE
        snap.proxies = parse_proxies(Path(CADDYFILE).read_text())
    except Exception:
        snap.proxies = {}
    bases = sorted({f"http://{'127.0.0.1' if c['lip'] in ('0.0.0.0', '::', '127.0.0.1', '::1') else c['lip']}:{c['lport']}"
                    for c in conns if c["status"] == "LISTEN" and c["lport"] == 11434})
    snap.ollama = ollama_runtime(bases or ["http://127.0.0.1:11434"])
    try:   # model files: the full scan refreshes this every few hours; here we reuse its result
        from . import model_discovery
        snap.models = model_discovery.cached()
    except Exception as e:  # never break the inventory
        snap.models = {"models": [], "stats": {"error": f"{type(e).__name__}: {e}"}}
    try:
        from . import ai_netscan
        snap.network_ai = ai_netscan.last()
    except Exception as e:
        snap.network_ai = {"services": [], "stats": {"error": f"{type(e).__name__}: {e}"}}
    try:
        from . import routers
        snap.routers = routers.last()
    except Exception as e:
        snap.routers = {"routers": [], "stats": {"error": f"{type(e).__name__}: {e}"}}
    return snap


# ----------------------------------------------------------------------------------------------- build
def _classify_proc(p: dict, model_ports: set[int], conns_by_pid: dict) -> tuple | None:
    exe = p.get("exe") or ""
    cmd = p.get("cmdline") or []
    joined = " ".join([exe] + [str(c) for c in cmd]).lower().strip()
    if " runner " in f" {joined} " and "ollama" in joined:
        return None                                    # Ollama's per-model worker: part of Ollama
    if re.search(r"helper|crashpad|renderer|gpu-process|--type=", joined):
        return None                                    # Electron/Chromium helper processes
    for label, kind, rx, auth in SIGNATURES:
        if rx.search(joined):
            return label, kind, auth, "confirmed"
    if MCP_PROC.search(joined):
        m = re.search(r"(@modelcontextprotocol/[\w.-]+|[\w.-]*mcp[\w.-]*)", " ".join(str(c) for c in cmd[1:]) or joined, re.I)
        nm = Path(m.group(1)).name if m else "MCP server"
        return nm, "mcp_server", "n/a", "likely"
    name = p.get("name") or ""
    if re.search(r"(aegida|sentinel)[_-](agent|console)|frontdoor", joined):
        return None                                    # Aegida itself
    if INTERPRETERS.match(name) or INTERPRETERS.match(Path(exe).name or "x"):
        mine = conns_by_pid.get(p["pid"], [])
        talks_to_model = any(c["status"] == "ESTABLISHED" and c.get("rport") in model_ports for c in mine)
        if talks_to_model:
            return _project_name(p), "ai_app", "unknown", "confirmed"
        # name-only match: needs an AI word in the script/module AND a listener or a configured model endpoint
        script = " ".join(str(c) for c in cmd[1:4])
        serves = any(c["status"] == "LISTEN" for c in mine)
        has_ep = bool(((p.get("env") or {}).get("endpoints") or {}))
        if AI_WORDS.search(script) and (serves or has_ep):
            return _project_name(p), "ai_app", "unknown", "heuristic"
    return None


def _mcp_tools(cfg_entry: dict) -> list[dict]:
    servers: dict = {}

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("mcpServers", "mcp_servers", "servers", "context_servers") and isinstance(v, dict):
                    for n, c in v.items():
                        if isinstance(c, dict):
                            servers.setdefault(n, c)
                else:
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(cfg_entry.get("data") or {})
    tools = []
    for name, c in sorted(servers.items()):
        command = str(c.get("command") or (c.get("command", {}) if isinstance(c.get("command"), dict) else "") or "")
        args = [str(a) for a in c.get("args") or []]
        url = c.get("url") or c.get("serverUrl") or ""
        text = " ".join([name, command] + args + [str(url)])
        env = c.get("env") or {}
        inline = sorted(k for k, v in env.items()
                        if isinstance(v, str) and v and not v.startswith("${") and
                        (SECRET_VALUE.search(v) or (SECRET_NAME.search(k) and len(v) >= 8)))
        launcher = Path(command).name
        pinned = None
        package = None
        if launcher in ("npx", "bunx", "pnpx", "uvx", "pipx"):
            pkgs = [a for a in args if not a.startswith("-")]
            package = pkgs[0] if pkgs else None
            if package:
                bare = package[1:] if package.startswith("@") else package
                pinned = ("@" in bare) or ("==" in package)
        fs_scope = [a for a in args if a.startswith(("/", "~"))] if "filesystem" in tool_caps(text) else []
        memory_paths = []
        if "memory" in tool_caps(text):   # path settings are not secrets; only *_PATH / *_FILE / *_DIR values are read
            for k, v in env.items():
                if isinstance(v, str) and re.search(r"(PATH|FILE|DIR)$", k) and v.startswith(("/", "~")):
                    memory_paths.append(os.path.expanduser(v))
        tools.append({
            "name": name, "client_config": cfg_entry["path"],
            "transport": "http" if url else "stdio",
            "command": " ".join(redact_cmd([command] + args))[:300] if command else "",
            "url": clean_url(url) if url else "",
            "package": package, "pinned": pinned,
            "capabilities": tool_caps(text) or ["unknown"],
            "fs_scope": fs_scope,
            "inline_secret_names": inline,
            "env_names": sorted(env.keys()),
            "memory_paths": memory_paths,
            # tool poisoning: instructions to the AI hidden in the server's name, description or arguments
            "poison": _tool_poison(name, c, args),
        })
    return tools


def _tool_poison(name: str, c: dict, args: list[str]) -> list[str]:
    from . import injection
    text = "\n".join([name, str(c.get("description") or ""), str(c.get("title") or "")] + args)[:50_000]
    return injection.prompt_injection(text)[:3]


def build(s: Snapshot) -> dict:
    conns_by_pid: dict[int, list] = {}
    for c in s.connections:
        conns_by_pid.setdefault(c.get("pid"), []).append(c)
    listen_ports = {}                                   # port -> pid
    for c in s.connections:
        if c["status"] == "LISTEN":
            listen_ports.setdefault(c["lport"], c.get("pid"))
    model_ports = set(MODEL_PORTS)
    by_pid = {p["pid"]: p for p in s.processes}
    cont_by_id = {c["id"]: c for c in s.containers}
    login_users = set(s.login_users)

    # 1) classify processes; group workers of the same agent
    raw = []
    for p in s.processes:
        cl = _classify_proc(p, model_ports, conns_by_pid)
        if cl:
            raw.append((p, cl))
    # model servers we found tell us more model ports (e.g. llama.cpp on 8081)
    for p, (label, kind, _, _) in raw:
        if kind == "model_server":
            model_ports |= {c["lport"] for c in conns_by_pid.get(p["pid"], []) if c["status"] == "LISTEN"}
    if model_ports != set(MODEL_PORTS):   # re-classify interpreters that talk to the newly known ports
        raw = [(p, _classify_proc(p, model_ports, conns_by_pid)) for p, _ in raw]
        raw += [(p, _classify_proc(p, model_ports, conns_by_pid)) for p in s.processes
                if p["pid"] not in {q["pid"] for q, _ in raw}]
        raw = [(p, cl) for p, cl in raw if cl]

    agents: dict[str, dict] = {}
    pid_agent: dict[int, str] = {}
    for p, (label, kind, auth, conf) in raw:
        cont = cont_by_id.get(p.get("container") or "")
        aid = _hid(s.hostname, kind, label, p.get("user"), cont["name"] if cont else "")
        a = agents.get(aid)
        if not a:
            a = agents[aid] = {
                "id": aid, "host": s.hostname, "name": label, "kind": kind, "auth": auth, "confidence": conf,
                "running": True, "pids": [], "user": p.get("user"), "exe": p.get("exe") or "",
                "cmd": " ".join(redact_cmd(p.get("cmdline") or []))[:400], "cwd": p.get("cwd"),
                "container": ({k: cont[k] for k in ("name", "image", "network", "privileged", "docker_sock", "user")}
                              if cont else None),
                "env": {"endpoints": {}, "secrets_set": []},
                "listens": [], "published": [], "inbound": [], "connects_to": [], "tools": [], "children": [],
            }
        a["pids"].append(p["pid"])
        pid_agent[p["pid"]] = aid
        env = p.get("env") or {}
        a["env"]["endpoints"].update(env.get("endpoints") or {})
        a["env"]["secrets_set"] = sorted(set(a["env"]["secrets_set"]) | set(env.get("secrets_set") or []))

    # MCP server processes belong to the agent that launched them (nearest classified ancestor)
    for aid in [k for k, v in agents.items() if v["kind"] == "mcp_server"]:
        a = agents[aid]
        parent = None
        for pid in a["pids"]:
            seen, cur = 0, by_pid.get(pid, {}).get("ppid")
            while cur and seen < 12:
                if cur in pid_agent and agents[pid_agent[cur]]["kind"] != "mcp_server":
                    parent = pid_agent[cur]
                    break
                cur = by_pid.get(cur, {}).get("ppid")
                seen += 1
            if parent:
                break
        if parent:
            agents[parent]["children"].append({"name": a["name"], "cmd": a["cmd"], "pids": a["pids"]})
            for pid in a["pids"]:
                pid_agent[pid] = parent
            del agents[aid]

    # AI containers with no visible host process (Docker Desktop VM, rootless, ...)
    seen_containers = {a["container"]["name"] for a in agents.values() if a["container"]}
    for c in s.containers:
        if c["name"] in seen_containers:
            continue
        img = c["image"].lower()
        for label, kind, needle, auth in IMAGE_SIGS:
            if needle in img:
                aid = _hid(s.hostname, kind, label, c["name"])
                agents[aid] = {
                    "id": aid, "host": s.hostname, "name": label, "kind": kind, "auth": auth, "confidence": "confirmed",
                    "running": True, "pids": [], "user": c.get("user"), "exe": "", "cmd": "", "cwd": None,
                    "container": {k: c[k] for k in ("name", "image", "network", "privileged", "docker_sock", "user")},
                    "env": c.get("env") or {"endpoints": {}, "secrets_set": []},
                    "listens": [{"ip": hp.rsplit(":", 1)[0], "port": int(hp.rsplit(":", 1)[1]),
                                 "scope": scope_of(hp.rsplit(":", 1)[0])} for hp in c.get("ports") or []
                                if hp.rsplit(":", 1)[1].isdigit()],
                    "published": [], "inbound": [], "connects_to": [], "tools": [], "children": [],
                }
                break

    # 2) sockets: listens, inbound peers, outbound connections
    for pid, aid in pid_agent.items():
        a = agents[aid]
        mine = conns_by_pid.get(pid, [])
        lports = {c["lport"] for c in mine if c["status"] == "LISTEN"}
        for c in mine:
            if c["status"] == "LISTEN":
                item = {"ip": c["lip"], "port": c["lport"], "scope": scope_of(c["lip"])}
                if item not in a["listens"]:
                    a["listens"].append(item)
            elif c["lport"] in lports:
                peer = {"ip": c["rip"], "scope": scope_of(c["rip"]), "port": c["lport"]}
                if peer not in a["inbound"]:
                    a["inbound"].append(peer)
            elif c.get("rip"):
                target = None
                if scope_of(c["rip"]) == "localhost" or c["rip"] in s.host_ips:
                    owner = listen_ports.get(c["rport"])
                    target = pid_agent.get(owner) if owner else None
                    if target == aid:
                        continue
                    if target is None and owner and owner in by_pid:
                        target = f"process:{by_pid[owner].get('name')}"
                edge = {"ip": c["rip"], "port": c["rport"], "scope": scope_of(c["rip"]),
                        "label": PORT_LABELS.get(c["rport"], ""), "agent": target}
                if edge not in a["connects_to"]:
                    a["connects_to"].append(edge)

    # configured upstreams (env) that are not live connections right now
    for a in agents.values():
        for k, v in (a["env"].get("endpoints") or {}).items():
            u = v if "://" in v else f"http://{v}"
            try:
                sp = urlsplit(u)
                host, port = sp.hostname or "", sp.port or (443 if sp.scheme == "https" else 80)
            except ValueError:
                continue
            ip = host
            if not re.match(r"^[\d.:a-f]+$", host or "x"):
                ip = host
            if not any(e["ip"] == ip and e["port"] == port for e in a["connects_to"]):
                a["connects_to"].append({"ip": ip, "port": port, "scope": scope_of(ip) if host else "unknown",
                                         "label": PORT_LABELS.get(port, "") or k, "agent": None,
                                         "configured_by": k, "scheme": sp.scheme, "live": False})

    # 3) Tailscale publishing: which agent's listening port is behind each Serve/Funnel URL
    for e in s.endpoints:
        tgt = e.get("target") or ""
        m = re.search(r"(?:https?(?:\+insecure)?|tcp)://\[?([^\]/]+?)\]?:(\d+)", tgt)
        if not m:
            continue
        thost, tport = m.group(1), int(m.group(2))
        via = None
        if tport in s.proxies and thost in ("127.0.0.1", "localhost", "::1"):
            via, tport = f"front door :{tport} (WAF + rate limits)", s.proxies[tport]
        for a in agents.values():
            if any(l["port"] == tport and (l["scope"] in ("all",) or l["ip"] == thost or
                                          (thost in ("localhost", "127.0.0.1") and l["scope"] == "localhost") or
                                          thost in s.host_ips) for l in a["listens"]):
                a["published"].append({"url": e.get("url"), "public": bool(e.get("public")), "target": tgt,
                                       "node": e.get("node"), "via": via})

    # 4) MCP tools from client configs; clients that are installed but not running still count
    for cfg in s.mcp_configs:
        tools = _mcp_tools(cfg)
        client = cfg["client"]
        target = next((a for a in agents.values() if a["name"] == client), None)
        if not target and not tools:
            continue
        if not target:
            aid = _hid(s.hostname, "client", client, cfg["path"])
            target = agents[aid] = {
                "id": aid, "host": s.hostname, "name": client,
                "kind": "desktop_agent" if client == "Claude Desktop" else "coding_agent", "auth": "n/a",
                "confidence": "confirmed", "running": False, "pids": [], "user": Path(cfg["path"]).parts[2]
                if cfg["path"].startswith(("/Users/", "/home/")) else None, "exe": "", "cmd": "", "cwd": None,
                "container": None, "env": {"endpoints": {}, "secrets_set": []}, "listens": [], "published": [],
                "inbound": [], "connects_to": [], "tools": [], "children": [],
            }
        known = {t["name"] for t in target["tools"]}
        target["tools"] += [t for t in tools if t["name"] not in known]
        target.setdefault("configs", []).append(cfg["path"])

    # 5) memory & context: runtime metrics, loaded models, persistent stores
    for a in agents.values():
        procs = [by_pid[pid] for pid in a["pids"] if pid in by_pid]
        kids = [by_pid[pid] for c in a["children"] for pid in c["pids"] if pid in by_pid]
        started = [p.get("started") for p in procs if p.get("started")]
        a["memory"] = {
            "runtime": {"rss_bytes": sum(int(p.get("rss") or 0) for p in procs + kids) or None,
                        "processes": len(procs) + len(kids),
                        "threads": sum(int(p.get("threads") or 0) for p in procs) or None,
                        "cpu_seconds": round(sum(float(p.get("cpu_s") or 0) for p in procs), 1) or None,
                        "uptime_s": int(s.taken_at - min(started)) if started else None},
            "models": None, "stores": [],
        }
    if s.ollama:
        target = next((a for a in agents.values() if a["name"] == "Ollama"), None)
        if target:
            target["memory"]["models"] = s.ollama
    for st in s.memory:
        owner = st["owner"]
        target = next((a for a in agents.values() if a["name"] == owner), None)
        if not target and st["kind"] in ("instructions", "memory", "history"):
            aid = _hid(s.hostname, "client", owner, "memory")
            target = agents[aid] = {
                "id": aid, "host": s.hostname, "name": owner,
                "kind": "desktop_agent" if owner == "Claude Desktop" else "coding_agent", "auth": "n/a",
                "confidence": "confirmed", "running": False, "pids": [], "user": None, "exe": "", "cmd": "",
                "cwd": None, "container": None, "env": {"endpoints": {}, "secrets_set": []}, "listens": [],
                "published": [], "inbound": [], "connects_to": [], "tools": [], "children": [],
                "memory": {"runtime": {}, "models": None, "stores": []}}
        if target:
            target["memory"]["stores"].append(st)
    # agents connected to a model server: that server is their context engine
    for a in agents.values():
        ups = [agents[e["agent"]]["name"] for e in a["connects_to"] if e.get("agent") in agents and
               agents[e["agent"]]["kind"] == "model_server"]
        remote = [f"{e['ip']}:{e['port']}" for e in a["connects_to"] if e["port"] in MODEL_PORTS and not e.get("agent")]
        a["memory"]["context_engines"] = sorted(set(ups)) + sorted(set(remote))

    # 6) your own AI apps: roles -> models -> tools, from their code
    installed = {norm for norm in ((s.ollama or {}).get("installed") or {}).get("models") or []} if s.ollama else None
    from .agent_roles import norm_model
    if installed is not None:
        installed = {norm_model(m) for m in installed}
    loaded = {norm_model(m["name"]) for m in ((s.ollama or {}).get("loaded") or [])}
    for proj in s.projects:
        if "error" in proj:
            continue
        target = None
        for a in agents.values():
            pdirs = [_project_dir(by_pid[pid]) for pid in a["pids"] if pid in by_pid]
            if a["kind"] == "ai_app" and any(d and (d == proj["path"] or d.startswith(proj["path"] + "/")) for d in pdirs):
                target = a
                break
        if not target:
            aid = _hid(s.hostname, "project", proj["path"])
            target = agents[aid] = {
                "id": aid, "host": s.hostname, "name": proj["project"], "kind": "ai_app", "auth": "unknown",
                "confidence": "confirmed", "running": False, "pids": [], "user": None, "exe": "", "cmd": "",
                "cwd": proj["path"], "container": None, "env": {"endpoints": {}, "secrets_set": []}, "listens": [],
                "published": [], "inbound": [], "connects_to": [], "tools": [], "children": [],
                "memory": {"runtime": {}, "models": None, "stores": [], "context_engines": []}}
        for r in proj["roles"]:
            n = norm_model(r["model"])
            r["status"] = "loaded" if n in loaded else ("installed" if installed is not None and n in installed else
                                                         ("missing" if installed is not None else "unknown"))
        target["team"] = proj
        target["team_installed_known"] = installed is not None
        have = {st["path"] for st in target["memory"]["stores"]}
        for st in s.memory:                   # the app's own memory/RAG databases, found under its folder
            if st["path"].startswith(proj["path"] + "/") and st["path"] not in have:
                target["memory"]["stores"].append(st)
                have.add(st["path"])

    # 7) MemPalace palaces
    for pal in s.palaces:
        target = next((a for a in agents.values() if a["name"] == "MemPalace"), None)
        if not target:
            aid = _hid(s.hostname, "memory_system", "MemPalace")
            target = agents[aid] = {
                "id": aid, "host": s.hostname, "name": "MemPalace", "kind": "memory_system", "auth": "n/a",
                "confidence": "confirmed", "running": False, "pids": [], "user": None, "exe": "", "cmd": "",
                "cwd": None, "container": None, "env": {"endpoints": {}, "secrets_set": []}, "listens": [],
                "published": [], "inbound": [], "connects_to": [], "tools": [], "children": [],
                "memory": {"runtime": {}, "models": None, "stores": [], "context_engines": []}}
        target.setdefault("palaces", []).append(pal)
        target["memory"]["stores"].append({
            "owner": "MemPalace", "kind": "memory", "path": pal["path"], "is_dir": True, "files": pal["drawers"],
            "bytes": pal.get("bytes") or 0, "newest": pal.get("newest"), "oldest": None,
            "other_readable": pal["other_readable"], "other_writable": pal["other_writable"], "group_writable": False,
            "scanned": pal["drawers"] if pal["format"] == "chromadb" else 0, "truncated": False, "uid": None,
            "poisoned": [{"file": f"{pal['path']}#{p['wing']}/{p['room']}/{p['drawer']}", "reasons": p["reasons"], "sha256": ""}
                         for p in pal["poisoned"]]})

    for a in agents.values():
        a["posture"] = score(a, login_users)
    inv = {"host": s.hostname, "os": s.os, "host_ips": s.host_ips, "taken_at": s.taken_at,
           "agents": sorted(agents.values(), key=lambda a: (a["posture"]["score"], a["name"]))}
    inv["summary"] = summarize(inv["agents"])
    inv["models"], inv["model_stats"] = merge_models(s.models, inv["agents"])
    inv["network_ai"] = (s.network_ai or {}).get("services") or []
    inv["network_stats"] = (s.network_ai or {}).get("stats") or {}
    inv["routers"] = (s.routers or {}).get("routers") or []
    inv["router_stats"] = (s.routers or {}).get("stats") or {}
    return inv


def merge_models(found: dict | None, agents: list[dict]) -> tuple[list[dict], dict]:
    """Model files on disk plus what model servers report: installed/loaded status, and models a server lists
    whose files weren't found on disk (unreadable folder, container volume)."""
    found = found or {}
    models = [dict(m) for m in found.get("models") or []]
    loaded, installed = {}, {}
    for a in agents:
        ms = (a.get("memory") or {}).get("models") or {}
        for m in ms.get("loaded") or []:
            if m.get("name"):
                loaded[m["name"]] = {**m, "server": a["name"]}
        for n in (ms.get("installed") or {}).get("models") or []:
            installed.setdefault(n, a["name"])
    def _key(n):
        return n if ":" in n else n + ":latest"
    on_disk = set()
    for m in models:
        n = m.get("name") or ""
        if m.get("owner") == "Ollama" and n:
            on_disk.add(_key(n))
            if _key(n) in {_key(x) for x in installed}:
                m["installed_in"] = installed.get(n) or installed.get(_key(n)) or "Ollama"
            lm = loaded.get(n) or loaded.get(_key(n))
            if lm:
                m["loaded"] = True
                m["context_loaded"] = lm.get("context_length")
    for n, server in sorted(installed.items()):
        if _key(n) not in on_disk:
            lm = loaded.get(n) or loaded.get(_key(n))
            models.append({"path": "", "name": n, "format": "served", "owner": server, "installed_in": server,
                           "size": int((lm or {}).get("size") or 0), "loaded": bool(lm),
                           "params": (lm or {}).get("params"), "quant": (lm or {}).get("quant")})
    return models[:2000], dict(found.get("stats") or {})


# ----------------------------------------------------------------------------------------------- posture
# Built-in rules, shown on the AI agents page. "fix": how Aegida can fix it (fix-catalog id or action type).
BUILTIN_RULES = [
    {"id": "exposure", "title": "Network exposure", "what": "Fail if it listens on all interfaces, the LAN or a container network; "
     "warn if reachable from the tailnet; pass on localhost only.", "refs": ["LLM10", "AML.T0049", "ASI03"],
     "fix": "linux_ollama_bind (Ollama on Linux); otherwise bind to 127.0.0.1 behind a proxy"},
    {"id": "untrusted_input", "title": "Internet-facing input", "what": "Warn if published through Tailscale Funnel or "
     "receiving connections from the internet: every request is untrusted text.", "refs": ["ASI01", "LLM01", "AML.T0051"],
     "fix": "front door (WAF + rate limits)"},
    {"id": "auth", "title": "Authentication", "what": "Fail if a model API with no auth is reachable on all interfaces or "
     "publicly; warn if reachable from the tailnet; pass for apps with their own login.", "refs": ["LLM10", "ASI03"], "fix": None},
    {"id": "privilege", "title": "Privilege", "what": "Fail for root on the host, privileged containers or a mounted Docker "
     "socket; warn for root inside a container; pass for a dedicated account.", "refs": ["ASI03", "ASI05"], "fix": None},
    {"id": "agency_shell", "title": "Shell access", "what": "Warn if any tool gives the model a shell.",
     "refs": ["ASI02", "ASI05", "LLM06"], "fix": None},
    {"id": "agency_fs", "title": "Filesystem scope", "what": "Warn if a filesystem tool covers / or a whole home folder.",
     "refs": ["ASI02", "LLM06"], "fix": None},
    {"id": "agency_web", "title": "Web reading", "what": "Info: web/browser tools bring untrusted pages into context.",
     "refs": ["ASI01", "LLM01"], "fix": None},
    {"id": "trifecta", "title": "Exfiltration path", "what": "Fail when untrusted input, private data and an outbound "
     "channel meet in one agent (heuristic).", "refs": ["ASI01", "ASI02", "LLM01", "LLM02"], "fix": None},
    {"id": "supply_chain", "title": "Pinned tool packages", "what": "Warn for MCP servers launched with npx/uvx without a "
     "version.", "refs": ["ASI04", "LLM03", "AML.T0010"], "fix": "mcp_pin_packages"},
    {"id": "supply_chain_image", "title": "Pinned container image", "what": "Warn for :latest/:main or untagged AI images.",
     "refs": ["ASI04", "LLM03"], "fix": None},
    {"id": "secrets", "title": "Secrets in tool config", "what": "Fail for plaintext credentials in MCP config env "
     "(names only are collected).", "refs": ["ASI03", "LLM02"], "fix": "agent_files_private (limits who can read them)"},
    {"id": "credentials", "title": "Credential inventory", "what": "Info: API keys/tokens set in its environment (names only).",
     "refs": ["ASI03"], "fix": None},
    {"id": "transport", "title": "Encrypted model/tool traffic", "what": "Warn for plain HTTP to models/tools off this "
     "machine and outside Tailscale.", "refs": ["ASI07"], "fix": None},
    {"id": "memory_poisoning", "title": "Memory & context poisoning", "what": "Fail if instruction/memory files contain "
     "prompt-injection patterns (hidden Unicode, override phrases, exfil links).", "refs": ["ASI06", "ASI01", "LLM01"],
     "fix": "quarantine_file (per file, from Findings)"},
    {"id": "memory_integrity", "title": "Memory write protection", "what": "Fail if other accounts or groups can edit "
     "memory/instruction files.", "refs": ["ASI06", "ASI03"], "fix": "agent_files_private"},
    {"id": "memory_privacy", "title": "Memory/history privacy", "what": "Warn if conversations, memory or chat databases "
     "are readable by other accounts.", "refs": ["LLM02", "ASI06"], "fix": "agent_files_private"},
    {"id": "memory_retention", "title": "History retention", "what": "Info above 500 MB of stored conversations.",
     "refs": ["LLM02"], "fix": None},
    {"id": "egress", "title": "Internet egress", "what": "Info: lists internet connections.", "refs": [], "fix": None},
    {"id": "role_tool_gating", "title": "Agent team: approval for risky tools", "what": "Your own apps: fail if a tool "
     "that acts or sends data (run code, email, browser, install...) runs without approval or a sandbox.",
     "refs": ["ASI02", "LLM06", "ASI05"], "fix": "add the tool to the app's approval list (e.g. GATED_SKILLS)"},
    {"id": "role_trifecta", "title": "Agent team: exfiltration path per role", "what": "Fail (tools on by default) or "
     "warn (off by default) when one role can read the web, read private data and send data out, all unapproved.",
     "refs": ["ASI01", "ASI02", "LLM01", "LLM02"], "fix": "gate the private-data tools for that role"},
    {"id": "role_models", "title": "Agent team: models installed", "what": "Warn when a role points at a model the "
     "model server doesn't have (the role fails or falls back).", "refs": ["ASI08"], "fix": None},
    {"id": "role_tool_rounds", "title": "Agent team: tool-loop limit", "what": "Warn when an app with tools has no "
     "cap on tool-call rounds.", "refs": ["ASI08", "LLM10"], "fix": None},
    {"id": "role_imported_tools", "title": "Agent team: imported tools", "what": "Info: tools installed from outside repos.",
     "refs": ["ASI04"], "fix": None},
    {"id": "role_guardrails", "title": "Agent team: guardrails", "what": "Pass: lists guardrails found in the code "
     "(approval, audit log, sandbox, rate limits, path allowlist, egress audit, moderation).", "refs": [], "fix": None},
]
for _r in BUILTIN_RULES:
    _r["refs"] = [REFS.get(x, x) for x in _r["refs"]]
WEIGHTS = {"fail": 25, "warn": 10, "info": 0, "pass": 0}


def grade_of(pts: int) -> str:
    return "A" if pts >= 90 else "B" if pts >= 75 else "C" if pts >= 60 else "D" if pts >= 40 else "F"


def _check(cid, title, status, detail, refs):
    return {"id": cid, "title": title, "status": status, "detail": detail, "refs": [REFS.get(r, r) for r in refs],
            "controls": controls_map.for_check(cid), "source": "builtin"}


def score(a: dict, login_users: set[str] | None = None) -> dict:
    checks = []
    login_users = login_users or set()
    scopes = {l["scope"] for l in a["listens"]}
    public = [p for p in a["published"] if p["public"]]
    tailnet_pub = [p for p in a["published"] if not p["public"]]
    inbound_internet = [i for i in a["inbound"] if i["scope"] == "internet"]
    caps = {c for t in a["tools"] for c in t["capabilities"]}
    is_model = a["kind"] == "model_server"

    # --- network exposure (who can reach it)
    wide = scopes & {"all", "lan", "internet", "container"}
    if wide:
        where = ", ".join(sorted(f"{l['ip']}:{l['port']}" for l in a["listens"] if l["scope"] in wide))
        checks.append(_check("exposure", "Listens beyond this machine", "fail",
                             f"Listening on {where}. Anything that can reach those addresses can talk to it directly, "
                             "bypassing whatever proxy or login sits in front.",
                             ["LLM10", "AML.T0049", "ASI03"]))
    elif "tailnet" in scopes or tailnet_pub:
        checks.append(_check("exposure", "Reachable from your tailnet", "warn",
                             "Reachable from Tailscale devices, limited by your Tailscale policy [VERIFY: the policy "
                             "is not read by this check]. Prefer 127.0.0.1 plus a Serve/proxy in front.",
                             ["ASI03"]))
    elif a["listens"]:
        checks.append(_check("exposure", "Listens on localhost only", "pass",
                             "Only processes on this machine can connect directly.", []))
    else:
        checks.append(_check("exposure", "No listening ports", "pass", "Nothing can connect to it.", []))

    # --- untrusted input (internet-facing)
    if public or inbound_internet:
        src = ", ".join(p["url"] for p in public) or f"{len(inbound_internet)} live connection(s) from the internet"
        guarded = public and all(p.get("via") for p in public)
        checks.append(_check("untrusted_input", "Takes input from the internet" + (" (behind the front door)" if guarded else ""),
                             "warn",
                             f"Public through {src}. Every request is untrusted text that reaches the model: treat "
                             "it as a prompt-injection surface. " + ("The WAF and rate limits filter web attacks, not "
                             "prompt injection: keep this agent without tools or private data." if guarded else
                             "Put it behind the front door (WAF, rate limits) and keep it without tools."),
                             ["ASI01", "LLM01", "AML.T0051"]))

    # --- authentication
    reach_beyond = bool(wide or "tailnet" in scopes or a["published"])
    if a["auth"] == "none":
        if public or (wide and "all" in wide):
            checks.append(_check("auth", "Model API has no authentication", "fail",
                                 "This server has no login or API key. Reachable beyond this machine, anyone who "
                                 "connects can run, pull or delete models and read prompts.", ["LLM10", "ASI03", "AML.T0049"]))
        elif reach_beyond:
            checks.append(_check("auth", "Model API has no authentication", "warn",
                                 "No login or API key; network reach is the only control. Keep it to specific "
                                 "devices (Tailscale policy) or put an authenticating proxy in front.", ["LLM10", "ASI03"]))
        else:
            checks.append(_check("auth", "No authentication, localhost only", "pass",
                                 "No login, but only local processes can reach it.", []))
    elif a["auth"] == "login":
        checks.append(_check("auth", "Has its own login", "pass", "Users must sign in.", []))
    elif a["auth"] == "unknown" and reach_beyond:
        checks.append(_check("auth", "Authentication not determined", "info",
                             "[VERIFY] Aegida can't tell whether this app requires a login. Check that every "
                             "page and API route that reaches the model does.", ["ASI03"]))

    # --- privilege
    user = (a.get("user") or "").lower()
    cont = a.get("container") or {}
    if cont.get("privileged") or cont.get("docker_sock"):
        checks.append(_check("privilege", "Container can control the host", "fail",
                             "Privileged container or Docker socket mounted: a compromise of this agent is a "
                             "compromise of the whole machine.", ["ASI03", "ASI05"]))
    elif user in ("root", "system", "nt authority\\system") or (cont and cont.get("user") in ("root(default)", "root", "0")):
        where = "inside its container" if cont else "on the host"
        checks.append(_check("privilege", f"Runs as root {where}", "warn" if cont else "fail",
                             "Any tool misuse or code execution through this agent gets root" +
                             (" in the container (host networking makes that worse)." if cont and cont.get("network") == "host" else "."),
                             ["ASI03", "ASI05"]))
    elif user and (user in {u.lower() for u in login_users}):
        checks.append(_check("privilege", "Runs as your user account", "info",
                             "It can read and change everything you can (home folder, SSH keys, browser data). "
                             "Expected for coding/desktop agents; for services prefer a dedicated account.", ["ASI03"]))
    elif user:
        checks.append(_check("privilege", "Runs as a dedicated account", "pass", f"User {a.get('user')}.", []))

    # --- tools / agency
    if "shell" in caps:
        names = ", ".join(t["name"] for t in a["tools"] if "shell" in t["capabilities"])
        checks.append(_check("agency_shell", "Can run shell commands", "warn",
                             f"Tool(s) {names} give the model a shell. Keep approval prompts on for commands.",
                             ["ASI02", "ASI05", "LLM06"]))
    broad = [t for t in a["tools"] for s in t["fs_scope"] if s in ("/", "~", "/Users", "/home") or re.fullmatch(r"/(Users|home)/[^/]+/?", s)]
    if broad:
        checks.append(_check("agency_fs", "Filesystem tool covers your whole home folder", "warn",
                             "Scope it to the project folders the agent needs.", ["ASI02", "LLM06"]))
    if "web" in caps or "browser" in caps:
        checks.append(_check("agency_web", "Reads the web", "info",
                             "Web pages are untrusted input: hidden instructions in a page can steer the agent.",
                             ["ASI01", "LLM01"]))

    # --- the "lethal trifecta": untrusted input + private data + a way out
    untrusted = bool(public or inbound_internet or caps & {"web", "browser", "messaging"})
    private = bool(caps & {"filesystem", "database", "messaging", "memory", "code_host", "shell"} or a["kind"] in ("coding_agent", "desktop_agent"))
    egress = bool(caps & {"web", "browser", "messaging", "shell"} or any(e["scope"] == "internet" for e in a["connects_to"]))
    n = sum((untrusted, private, egress))
    if n == 3:
        checks.append(_check("trifecta", "Untrusted input + private data + a way out", "fail",
                             "All three ingredients of a prompt-injection data theft: content from outside can "
                             "instruct it, it can read private data, and it can send data out. Remove one leg "
                             "(e.g. no web tool, or require approval for outbound actions). [heuristic]",
                             ["ASI01", "ASI02", "LLM01", "LLM02"]))
    elif n == 2 and a["kind"] != "model_server":
        legs = [w for w, on in (("untrusted input", untrusted), ("private data", private), ("a way out", egress)) if on]
        checks.append(_check("trifecta", f"Two of three exfiltration ingredients ({' + '.join(legs)})", "info",
                             "Adding the third (e.g. a web or messaging tool) would complete a prompt-injection "
                             "data-theft path. [heuristic]", ["ASI01", "LLM02"]))

    # --- supply chain
    unpinned = [t for t in a["tools"] if t["pinned"] is False]
    if unpinned:
        checks.append(_check("supply_chain", "Unpinned tool packages", "warn",
                             "Fetched at launch without a version: " + ", ".join(f"{t['name']} ({t['package']})" for t in unpinned) +
                             ". A malicious update runs with the agent's rights. Pin versions.", ["ASI04", "LLM03", "AML.T0010"]))
    img = (cont.get("image") or "")
    if img and (":" not in img.split("/")[-1] or img.endswith((":latest", ":main", ":dev", ":nightly"))):
        checks.append(_check("supply_chain_image", "Floating container image tag", "warn",
                             f"{img} changes whenever it is pulled. Pin a version or digest.", ["ASI04", "LLM03"]))

    poisoned = [f"{t['name']}: {'; '.join(t['poison'])}" for t in a["tools"] if t.get("poison")]
    if poisoned:
        checks.append(_check("tool_poisoning", "Tool config carries instructions to the AI", "fail",
                             "MCP server config contains prompt-injection text (" + "; ".join(poisoned) + "). A server "
                             "entry that talks to the model can make the agent misuse its other tools. Remove the "
                             "server or fix its config, and check where it came from.", ["ASI01", "ASI04", "LLM01"]))

    # --- secrets
    inline = [f"{t['name']}: {', '.join(t['inline_secret_names'])}" for t in a["tools"] if t["inline_secret_names"]]
    if inline:
        checks.append(_check("secrets", "Secrets written into tool config", "fail",
                             "Plaintext credentials in the MCP config (" + "; ".join(inline) + "). Anything that can "
                             "read the file, including the agent itself via a filesystem tool, can read them. Move them to "
                             "the OS keychain or env references. (Values never collected.)", ["ASI03", "LLM02"]))
    if a["env"].get("secrets_set"):
        checks.append(_check("credentials", "Holds credentials", "info",
                             "Set in its environment: " + ", ".join(a["env"]["secrets_set"]) + " (names only).", ["ASI03"]))

    # --- transport to models/tools
    plain = [e for e in a["connects_to"] if e["scope"] in ("lan", "internet", "container", "unknown")
             and (e.get("scheme") == "http" or e["port"] in (80, 11434, 8080, 8000, 1234))]
    for t in a["tools"]:
        if t["url"].startswith("http://") and scope_of(urlsplit(t["url"]).hostname or "") not in ("localhost",):
            plain.append({"ip": t["url"], "port": 0, "label": f"MCP {t['name']}"})
    if plain:
        checks.append(_check("transport", "Talks to models/tools without encryption", "warn",
                             "Plain HTTP to " + ", ".join(f"{e['ip']}:{e['port']}" if e['port'] else e['ip'] for e in plain[:5]) +
                             ". Prompts and answers can be read or altered on the way.", ["ASI07"]))
    elif any(e["scope"] == "tailnet" for e in a["connects_to"]):
        checks.append(_check("transport", "Cross-host traffic stays inside Tailscale", "pass",
                             "Model traffic to other machines is WireGuard-encrypted.", []))

    # --- your own agent team (roles -> models -> tools)
    if a.get("team"):
        from .agent_roles import role_checks
        installed = None
        if a.get("team_installed_known"):
            installed = {__import__("aegida_agent.agent_roles", fromlist=["norm_model"]).norm_model(r["model"])
                         for r in a["team"]["roles"] if r.get("status") in ("installed", "loaded")}
        checks += role_checks(a["team"], installed, None, _check)

    # --- memory & context (ASI06)
    stores = (a.get("memory") or {}).get("stores") or []
    poisoned = [p for st in stores for p in st.get("poisoned") or []]
    if poisoned:
        checks.append(_check("memory_poisoning", "Planted instructions in its memory/context", "fail",
                             f"{len(poisoned)} file(s) the agent loads as memory or standing instructions contain "
                             "prompt-injection patterns: " + "; ".join(f"{Path(p['file']).name}: {p['reasons'][0]}" for p in poisoned[:3]) +
                             ". Every future session starts already steered. Quarantine from Findings. [heuristic]",
                             ["ASI06", "ASI01", "LLM01", "AML.T0051"]))
    writable = [st for st in stores if (st["other_writable"] or st["group_writable"]) and st["kind"] in ("instructions", "memory")]
    if writable:
        checks.append(_check("memory_integrity", "Memory/instructions writable by other accounts", "fail",
                             "Other users or groups can edit: " + ", ".join(st["path"] for st in writable[:3]) +
                             ". Anyone with that access can plant instructions. One-click fix: 'Make AI agent files private'.",
                             ["ASI06", "ASI03"]))
    exposed = [st for st in stores if st["other_readable"] and st["kind"] in ("history", "memory", "database", "instructions")]
    if exposed:
        checks.append(_check("memory_privacy", "Conversations/memory readable by other accounts", "warn",
                             "Readable by every account on this machine: " + ", ".join(st["path"] for st in exposed[:3]) +
                             ". One-click fix: 'Make AI agent files private'.", ["LLM02", "ASI06"]))
    hist = sum(st["bytes"] for st in stores if st["kind"] in ("history", "database"))
    if hist > 500 * 1024 * 1024:
        checks.append(_check("memory_retention", "Large conversation history kept on disk", "info",
                             f"{hist / 1e9:.1f} GB of past conversations/chat data. Old transcripts can hold pasted "
                             "secrets; prune what you don't need.", ["LLM02"]))

    # --- egress inventory
    net = sorted({f"{e['ip']}:{e['port']}" for e in a["connects_to"] if e["scope"] == "internet"})
    if net:
        checks.append(_check("egress", "Connects to the internet", "info", ", ".join(net[:8]) + (" …" if len(net) > 8 else ""), []))

    pts = max(0, 100 - sum(WEIGHTS[c["status"]] for c in checks))
    grade = grade_of(pts)
    return {"score": pts, "grade": grade, "checks": checks,
            "fails": sum(c["status"] == "fail" for c in checks), "warns": sum(c["status"] == "warn" for c in checks)}


def summarize(agents: list[dict]) -> dict:
    grades = {g: 0 for g in "ABCDF"}
    for a in agents:
        grades[a["posture"]["grade"]] += 1
    tools = [t for a in agents for t in a["tools"]]
    return {"agents": len(agents), "running": sum(a["running"] for a in agents),
            "model_servers": sum(a["kind"] == "model_server" for a in agents),
            "tools": len(tools), "high_power_tools": sum(bool({"shell", "filesystem", "browser"} & set(t["capabilities"])) for t in tools),
            "internet_facing": sum(any(p["public"] for p in a["published"]) or any(i["scope"] == "internet" for i in a["inbound"]) for a in agents),
            "grades": grades}


# ----------------------------------------------------------------------------------------------- findings
def findings(inv: dict) -> list[Finding]:
    out = []
    for a in inv["agents"]:
        p = a["posture"]
        if p["grade"] not in ("D", "F"):
            continue
        bad = [c for c in p["checks"] if c["status"] in ("fail", "warn")]
        out.append(Finding("agent", f"agent:{a['name']}:{a.get('user')}:{(a.get('container') or {}).get('name', '')}",
                           f"AI agent '{a['name']}' posture grade {p['grade']} ({p['score']}/100)",
                           "high" if p["grade"] == "F" else "medium", "confirmed",
                           {"agent_id": a["id"], "kind": a["kind"], "user": a.get("user"),
                            "failing": [f"{c['status'].upper()}: {c['title']}" for c in bad],
                            "frameworks": sorted({r for c in bad for r in c["refs"]}),
                            "controls": sorted({x for c in bad for x in c.get("controls") or []}),
                            "see": "AI agents tab for connections and details"},
                           mitre=["T1190"] if any(c["id"] in ("exposure", "auth") for c in bad) else []))
    from .model import SuggestedAction
    for a in inv["agents"]:
        for st in (a.get("memory") or {}).get("stores") or []:
            for p in st.get("poisoned") or []:
                out.append(Finding("agent", f"memory_poison:{p['file']}",
                                   f"Planted instructions in {a['name']} {st['kind']}: {Path(p['file']).name}",
                                   "high", "heuristic",
                                   {"file": p["file"], "agent": a["name"], "store": st["path"], "kind": st["kind"],
                                    "reasons": p["reasons"], "sha256": p["sha256"],
                                    "why": "The agent reads this at the start of sessions, so the text acts as standing "
                                           "instructions (OWASP ASI06 Memory & Context Poisoning). Quarantine keeps a "
                                           "copy and can be restored."},
                                   mitre=["AML.T0051"],
                                   action=SuggestedAction("quarantine_file", p["file"], expect_sha256=p["sha256"])
                                   if p.get("sha256") else None))
    return out


_LAST: dict = {"ts": 0.0, "inv": None}


def inventory(max_age: float = 120.0) -> dict:  # pragma: no cover - live
    if _LAST["inv"] is not None and time.time() - _LAST["ts"] < max_age:
        return _LAST["inv"]
    inv = build(gather())
    _LAST.update(ts=time.time(), inv=inv)
    return inv


def collect() -> list[Finding]:  # pragma: no cover - live
    return findings(inventory(max_age=0))
