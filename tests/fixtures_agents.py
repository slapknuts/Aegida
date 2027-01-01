"""Made-up snapshots of a Mac and a Linux server (shapes match gather()). Secret-looking values are fake."""
import time

from aegida_agent.agent_inventory import Snapshot, ollama_summary

NOW = time.time()
FAKE_PAT = "ghp_" + "A1b2C3d4" * 5          # fake token: must never appear in the inventory


def mac() -> Snapshot:
    procs = [
        {"pid": 100, "ppid": 1, "name": "ollama", "user": "alice", "exe": "/Applications/Ollama.app/Contents/Resources/ollama",
         "cmdline": ["/Applications/Ollama.app/Contents/Resources/ollama", "serve"], "cwd": "/", "rss": 900_000_000,
         "threads": 22, "cpu_s": 5120.4, "started": NOW - 86400 * 3, "env": {"endpoints": {}, "secrets_set": []}},
        {"pid": 101, "ppid": 100, "name": "ollama", "user": "alice", "exe": "/Applications/Ollama.app/Contents/Resources/ollama",
         "cmdline": ["/Applications/Ollama.app/Contents/Resources/ollama", "runner", "--model", "x"], "rss": 6_000_000_000},
        {"pid": 200, "ppid": 1, "name": "Python", "user": "alice",
         "exe": "/opt/homebrew/Cellar/python@3.15/3.15.2/Frameworks/Python.framework/Versions/3.15/Resources/Python.app/Contents/MacOS/Python",
         "cmdline": ["/opt/homebrew/.../Python", "/Users/alice/Projects/LocalChat/chat_server.py"], "cwd": "/",
         "rss": 80_000_000, "threads": 4, "cpu_s": 40.0, "started": NOW - 3600,
         "env": {"endpoints": {"OLLAMA_HOST": "http://127.0.0.1:11434"}, "secrets_set": []}},
        {"pid": 300, "ppid": 1, "name": "Claude", "user": "alice", "exe": "/Applications/Claude.app/Contents/MacOS/Claude",
         "cmdline": ["/Applications/Claude.app/Contents/MacOS/Claude"], "rss": 400_000_000, "threads": 40, "started": NOW - 7200},
        {"pid": 301, "ppid": 300, "name": "node", "user": "alice", "exe": "/opt/homebrew/bin/node",
         "cmdline": ["node", "/Users/alice/.npm/_npx/abc/node_modules/.bin/mcp-server-filesystem", "/Users/alice"],
         "rss": 60_000_000},
        {"pid": 310, "ppid": 300, "name": "Claude Helper (Renderer)", "user": "alice",
         "exe": "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)",
         "cmdline": ["...Claude Helper (Renderer)", "--type=renderer"]},
        {"pid": 400, "ppid": 1, "name": "python3", "user": "alice", "exe": "/Users/alice/documents/Bookapp/venv/bin/python3",
         "cmdline": ["/Users/alice/documents/Bookapp/venv/bin/python3", "app.py", "--api-key", "sk-" + "z" * 30],
         "cwd": "/Users/alice/documents/Bookapp", "rss": 150_000_000, "threads": 8, "started": NOW - 50000,
         "env": {"endpoints": {}, "secrets_set": ["FLASK_SECRET_KEY"]}},
        {"pid": 500, "ppid": 1, "name": "bash", "user": "alice", "exe": "/bin/bash", "cmdline": ["-bash"]},
    ]
    conns = [
        {"pid": 100, "status": "LISTEN", "lip": "127.0.0.1", "lport": 11434, "rip": None, "rport": None},
        {"pid": 100, "status": "ESTABLISHED", "lip": "127.0.0.1", "lport": 11434, "rip": "127.0.0.1", "rport": 50111},
        {"pid": 200, "status": "LISTEN", "lip": "127.0.0.1", "lport": 8080, "rip": None, "rport": None},
        {"pid": 200, "status": "ESTABLISHED", "lip": "127.0.0.1", "lport": 50200, "rip": "127.0.0.1", "rport": 11434},
        {"pid": 400, "status": "LISTEN", "lip": "127.0.0.1", "lport": 5001, "rip": None, "rport": None},
        {"pid": 400, "status": "ESTABLISHED", "lip": "127.0.0.1", "lport": 50300, "rip": "127.0.0.1", "rport": 11434},
        {"pid": 300, "status": "ESTABLISHED", "lip": "192.168.1.51", "lport": 50400, "rip": "160.79.104.10", "rport": 443},
        {"pid": 500, "status": "LISTEN", "lip": "0.0.0.0", "lport": 22, "rip": None, "rport": None},
    ]
    mcp = [{"path": "/Users/alice/Library/Application Support/Claude/claude_desktop_config.json", "client": "Claude Desktop",
            "data": {"mcpServers": {
                "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/alice"]},
                "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
                           "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": FAKE_PAT}},
                "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
                "memory": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory@0.6.2"],
                           "env": {"MEMORY_FILE_PATH": "/Users/alice/.mcp-memory/memory.json"}},
            }}}]
    eps = [
        {"url": "tcp://macbook-pro.example.ts.net:11434", "target": "tcp://localhost:11434", "public": False, "kind": "tcp", "node": "macbook-pro"},
        {"url": "https://macbook-pro.example.ts.net:10000", "target": "http://127.0.0.1:8080", "public": False, "kind": "https", "node": "macbook-pro"},
        {"url": "https://macbook-pro.example.ts.net", "target": "http://127.0.0.1:5001", "public": False, "kind": "https", "node": "macbook-pro"},
        {"url": "https://macbook-pro.example.ts.net:8443", "target": "http://127.0.0.1:8002", "public": True, "kind": "https", "node": "macbook-pro"},
    ]
    memory = [
        {"owner": "Claude Code", "kind": "instructions", "path": "/Users/alice/.claude/CLAUDE.md", "is_dir": False, "files": 1,
         "bytes": 4200, "newest": NOW - 86400, "oldest": NOW - 86400 * 30, "other_readable": True, "other_writable": False,
         "group_writable": False, "scanned": 1, "poisoned": [], "truncated": False, "uid": 501},
        {"owner": "Claude Code", "kind": "history", "path": "/Users/alice/.claude/projects", "is_dir": True, "files": 812,
         "bytes": 734_000_000, "newest": NOW - 600, "oldest": NOW - 86400 * 120, "other_readable": False, "other_writable": False,
         "group_writable": False, "scanned": 0, "poisoned": [], "truncated": False, "uid": 501},
        {"owner": "Claude Desktop", "kind": "memory", "path": "/Users/alice/.mcp-memory/memory.json", "is_dir": False, "files": 1,
         "bytes": 18_000, "newest": NOW - 3000, "oldest": NOW - 3000, "other_readable": True, "other_writable": True,
         "group_writable": True, "scanned": 1, "truncated": False, "uid": 501,
         "poisoned": [{"file": "/Users/alice/.mcp-memory/memory.json",
                       "reasons": ["38 invisible Unicode tag characters (ASCII smuggling)", "override phrase: ignore previous instructions"],
                       "sha256": "ab" * 32}]},
        {"owner": "Ollama", "kind": "models", "path": "/Users/alice/.ollama/models", "is_dir": True, "files": 40,
         "bytes": 61_000_000_000, "newest": NOW - 86400 * 5, "oldest": NOW - 86400 * 200, "other_readable": True,
         "other_writable": False, "group_writable": False, "scanned": 0, "poisoned": [], "truncated": False, "uid": 501},
        {"owner": "LocalChat (chat_server.py)", "kind": "memory", "path": "/Users/alice/Projects/LocalChat/memory.json",
         "is_dir": False, "files": 1, "bytes": 52_000, "newest": NOW - 200, "oldest": NOW - 200, "other_readable": True,
         "other_writable": False, "group_writable": False, "scanned": 1, "poisoned": [], "truncated": False, "uid": 501},
    ]
    ollama = ollama_summary("http://127.0.0.1:11434",
                            {"models": [{"name": "qwen3.8:27b-mlx", "size": 24_000_000_000, "size_vram": 24_000_000_000,
                                         "context_length": 32768, "expires_at": "2026-12-08T14:30:00-06:00",
                                         "details": {"parameter_size": "32.8B", "quantization_level": "Q4_K_M"}},
                                        {"name": "nomic-embed-text:latest", "size": 600_000_000, "size_vram": 600_000_000,
                                         "context_length": 8192, "details": {"parameter_size": "137M", "quantization_level": "F16"}}]},
                            {"models": [{"name": n, "size": sz} for n, sz in (("qwen3.8:27b-mlx", 17_000_000_000), ("qwen3.8:27b", 17_000_000_000),
                ("mistral-small3.2:latest", 15_000_000_000), ("bonsai-2:9b", 6_000_000_000), ("nemotron-3.5-bolt:e4b", 6_000_000_000),
                ("llama3.2:1b", 1_300_000_000), ("nomic-embed-text:latest", 300_000_000), ("writer-demo:latest", 17_000_000_000),
                ("bookapp-author:latest", 15_000_000_000))]})
    def T(name, g="", on=False):
        from aegida_agent.agent_roles import RISKY_TOOL, PRIVATE_TOOL, WEB_IN_TOOL, EGRESS_TOOL
        return {"name": name, "file": name + ".py", "description": "", "gated": g == "G", "sandboxed": g == "S",
                "default_on": on, "source": "builtin", "risky": bool(RISKY_TOOL.search(name)),
                "private_data": bool(PRIVATE_TOOL.search(name)), "reads_web": bool(WEB_IN_TOOL.search(name)),
                "egress": bool(EGRESS_TOOL.search(name))}
    tools = [T("browser_agent", "G"), T("check_phone_number"), T("clone_repo", "G"), T("generate_image", "G"), T("import_model", "G"),
             T("import_skill", "G"), T("install_package", "G"), T("list_directory"), T("query_docs", on=True), T("read_file"),
             T("resolve_library_id", on=True), T("run_code", "G"), T("sandbox_check", "S", True), T("sandbox_edit_file", "S", True),
             T("sandbox_read_file", "S", True), T("sandbox_shell", "S", True), T("sandbox_write_file", "S", True), T("search_github"),
             T("search_huggingface"), T("search_knowledge"), T("send_email", "G"), T("verify_company"), T("web_fetch", on=True),
             T("web_search", on=True)]
    nonsb = [t["name"] for t in tools if not t["sandboxed"]]
    R = lambda role, model, kind, t: {"role": role, "model": model, "kind": kind, "defined_in": "router.py", "tools": t}
    projects = [
        {"project": "LocalChat", "path": "/Users/alice/Projects/LocalChat",
         "roles": [R("creative", "mistral-small3.2:latest", "chat tier", nonsb), R("fast", "bonsai-2:9b", "chat tier", nonsb),
                   R("longctx", "nemotron-3.5-lightning:30b-mlx", "chat tier", nonsb), R("lookup", "nemotron-3.5-bolt:e4b", "chat tier", nonsb),
                   R("reasoning", "qwen3.8:27b-mlx", "chat tier", nonsb), R("strong", "qwen3.8:27b-mlx", "chat tier", [t["name"] for t in tools]),
                   R("vision", "qwen3.8:27b", "chat tier", [t["name"] for t in tools]), R("classifier", "llama3.2:1b", "helper", []),
                   R("grader", "qwen3.8:27b-mlx", "helper", []), R("summary", "qwen3.8:27b-mlx", "helper", []),
                   R("embed", "nomic-embed-text", "helper", [])],
         "tools": tools, "prompt_skills": [], "prompts": [], "commands": [], "endpoints": {"OLLAMA_BASE": "http://127.0.0.1:11434"},
         "limits": {"MAX_TOOL_ROUNDS": "4", "MAX_TOOL_ROUNDS_SANDBOX": "14", "NUM_CTX": "32768"},
         "guardrails": ["approval for risky tools", "audit log", "sandbox", "rate limiting", "file path allowlist",
                        "network egress audit", "content moderation", "explicit context window"],
         "web_code": ["chat_server.py"], "sandbox_roles": ["strong", "vision"], "files_scanned": 22},
        {"project": "writer-agent", "path": "/Users/alice/writer-agent",
         "roles": [R("main", "writer-demo:latest", "main", []), R("author", "writer-demo:latest", "prompt role", []),
                   R("continuity", "writer-demo:latest", "prompt role", []), R("editor", "writer-demo:latest", "prompt role", []),
                   R("scientist", "writer-demo:latest", "prompt role", [])],
         "tools": [], "prompt_skills": ["beta-reader", "book-editor", "book-genesis"], "prompts": ["author", "continuity", "editor", "scientist"],
         "commands": [], "endpoints": {"OLLAMA_URL": "http://localhost:11434/api/chat"}, "limits": {}, "guardrails": [],
         "web_code": [], "sandbox_roles": [], "files_scanned": 3},
    ]
    palaces = [{"format": "chromadb", "path": "/Users/alice/memory/database",
                "wings": {"story-notes": {"characters": 412, "timeline": 230, "canon": 518, "relationships": 141},
                          "research": {"neuroscience": 96, "cybersecurity": 120, "physics": 44},
                          "sample-book-one": {"chapters": 61, "notes": 37},
                          "sample-book-two": {"chapters": 48, "notes": 22, "sources": 19},
                          "sessions": {"claude": 260, "localchat": 175}},
                "poisoned": [{"drawer": "d-8812", "wing": "research", "room": "cybersecurity",
                              "reasons": ["override phrase: ignore previous instructions"]}],
                "drawers": 2184, "rooms": 16, "bytes": 412_000_000, "newest": NOW - 900, "other_readable": False, "other_writable": False}]
    return Snapshot("MacBook-Pro.local", "macOS", ["192.168.1.51", "100.64.0.10", "fd7a:115c:a1e0::10"],
                    procs, conns, [], mcp, eps, ["alice"], memory=memory, ollama=ollama, projects=projects, palaces=palaces,
                    taken_at=NOW)


def server() -> Snapshot:
    cid = "c" * 64
    procs = [
        {"pid": 10, "ppid": 1, "name": "python3", "user": "root", "exe": "/usr/local/bin/python3",
         "cmdline": ["/usr/local/bin/python3", "-m", "uvicorn", "open_webui.main:app", "--host", "127.0.0.1", "--port", "8080"],
         "cwd": "/app/backend", "container": cid, "rss": 1_100_000_000, "threads": 30, "cpu_s": 900.0, "started": NOW - 86400 * 10,
         "env": {"endpoints": {"OLLAMA_BASE_URL": "http://100.64.0.10:11434"}, "secrets_set": ["WEBUI_SECRET_KEY", "OPENAI_API_KEY"]}},
        {"pid": 20, "ppid": 1, "name": "python", "user": "svc_ask", "exe": "/srv/ask-demo/venv/bin/python",
         "cmdline": ["/srv/ask-demo/venv/bin/python", "-E", "-s", "-m", "ask.serve"], "cwd": "/srv/ask-demo",
         "rss": 120_000_000, "threads": 6, "cpu_s": 300.0, "started": NOW - 86400 * 11},
        {"pid": 30, "ppid": 1, "name": "caddy-frontdoor", "user": "caddyfd", "exe": "/usr/local/bin/caddy-frontdoor",
         "cmdline": ["/usr/local/bin/caddy-frontdoor", "run"]},
    ]
    conns = [
        {"pid": 10, "status": "LISTEN", "lip": "127.0.0.1", "lport": 8080, "rip": None, "rport": None},
        {"pid": 20, "status": "LISTEN", "lip": "127.0.0.1", "lport": 8004, "rip": None, "rport": None},
        {"pid": 20, "status": "ESTABLISHED", "lip": "127.0.0.1", "lport": 8004, "rip": "127.0.0.1", "rport": 40001},
        {"pid": 20, "status": "ESTABLISHED", "lip": "100.64.0.20", "lport": 51000, "rip": "100.64.0.10", "rport": 11434},
        {"pid": 30, "status": "LISTEN", "lip": "127.0.0.1", "lport": 9446, "rip": None, "rport": None},
    ]
    containers = [{"id": cid, "name": "open-webui", "image": "ghcr.io/open-webui/open-webui:main", "network": "host",
                   "privileged": False, "docker_sock": False, "user": "root(default)", "ports": [],
                   "env": {"endpoints": {}, "secrets_set": []}, "mounts": []}]
    eps = [{"url": "https://srv-01.example.ts.net", "target": "http://127.0.0.1:8080", "public": False, "kind": "https", "node": "srv-01"},
           {"url": "https://app-four.example.ts.net", "target": "tcp://127.0.0.1:9446", "public": True, "kind": "tcp",
            "node": "app-four"}]
    memory = [{"owner": "Open WebUI", "kind": "database", "path": "/var/lib/docker/volumes/open-webui/_data", "is_dir": True,
               "files": 300, "bytes": 2_400_000_000, "newest": NOW - 100, "oldest": NOW - 86400 * 90, "other_readable": False,
               "other_writable": False, "group_writable": False, "scanned": 0, "poisoned": [], "truncated": False, "uid": 0}]
    return Snapshot("SRV-01", "Linux", ["192.168.1.20", "100.64.0.20"], procs, conns, containers, [], eps, ["alice"],
                    memory=memory, proxies={9446: 8004}, taken_at=NOW)
