# Aegida: agentic AI security posture management

Aegida finds every AI agent, model server and agent tool on the machines it protects. For each one it maps
what the agent connects to and what it remembers, scores its security posture against the OWASP Top 10 for
Agentic Applications 2026 and the OWASP Top 10 for LLM Applications 2025, and fixes what can be fixed safely,
automatically if you allow it.

## What it inventories

| Source | Examples | How |
|---|---|---|
| Running processes | Ollama, llama.cpp, vLLM, LM Studio, Open WebUI, LiteLLM, Claude Code, Claude Desktop, Cursor, Codex/Gemini CLI, aider | Signature catalog over the command line and executable path |
| Custom AI apps | Your own chat servers and scripts | Any interpreter process with a live connection to a model port (confirmed), or an AI name plus a listener or model endpoint (heuristic, tagged `[VERIFY]`) |
| MCP tools | Servers in Claude Desktop, Claude Code, Cursor, Windsurf, Zed, Continue and VS Code configs | Config parsing, including clients that aren't running |
| AI containers | Open WebUI, Ollama, LiteLLM, Flowise, n8n... | `docker inspect`, linked to host processes through cgroups |
| Publishing | Tailscale Serve and Funnel, including the Caddy front-door hop | Serve config, plus the Caddyfile `reverse_proxy` map |

## Connections

* **Inbound:** listening addresses, classified as localhost, tailnet, LAN, all interfaces or container network. Also published URLs (internet or tailnet, and whether they go through the WAF) and the live clients connected right now.
* **Outbound:** live connections plus configured endpoints (`OLLAMA_BASE_URL` and similar). They resolve to the agent on the other end, across hosts: the console matches each host's IP addresses and ports, so *your server Open WebUI → MacBook Ollama* is one edge on the map.

## Memory and context

* **Runtime:** RAM, processes, threads, CPU time and uptime for each agent. For Ollama: the loaded models, their GPU versus CPU memory, context window and unload time, plus which agents use them.
* **Persistent memory and context:** standing instructions (CLAUDE.md, rules), saved memory (MCP memory files), conversation history, chat and RAG databases, and model weights. For each: size, file count, age and permissions.
* **Poisoning scan (ASI06):** instruction and memory files are scanned for planted prompt injection: invisible Unicode tag characters, zero-width runs, bidi overrides, override phrases, and exfiltration links hidden in HTML. A hit becomes a high-severity finding with a quarantine action.

## Posture rules

The 18 built-in rules are listed on the AI agents page. Each fail costs 25 points and each warning 10. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below.

| Rule | Standards |
|---|---|
| Network exposure, authentication | LLM10, ASI03, ATLAS AML.T0049 |
| Internet-facing input | ASI01, LLM01, ATLAS AML.T0051 |
| Privilege (root, privileged container, Docker socket) | ASI03, ASI05 |
| Shell access, filesystem scope, web reading | ASI02, ASI05, LLM06, ASI01 |
| Exfiltration path: untrusted input + private data + a way out | ASI01, ASI02, LLM01, LLM02 |
| Pinned tool packages, pinned images | ASI04, LLM03, ATLAS AML.T0010 |
| Secrets in tool config, credential inventory | ASI03, LLM02 |
| Encrypted model and tool traffic | ASI07 |
| Memory poisoning, memory write protection, history privacy, retention | ASI06, LLM02 |

**Custom rules** are added in the GUI as conditions on inventory fields (25 fields, 9 operators, for example
`tool_capability equals messaging`). They're data, evaluated in the console, so a rule can't execute anything on a
host. Regexes are length-limited and patterns with nested repeats are rejected. Built-in rules can be switched off
and stay visible, marked as off.

## Fixing

| Risk | Fix | Mode |
|---|---|---|
| Memory or config readable/writable by other accounts | `agent_files_private`: removes group and other access; reversible | One click, or automatic |
| Unpinned MCP packages | `mcp_pin_packages`: pins to the version already in the npx cache, so no download and no behaviour change; private backup; reversible, and revert refuses if the file was edited since | One click, or automatic |
| Ollama on all interfaces (Linux) | `linux_ollama_bind` | One click (medium risk, never automatic) |
| Poisoned memory file | Quarantine (SHA-256 pinned, restorable) | One click |

**Automatic fixing** is opt-in per fix type. You type `AUTOFIX` to turn it on, and only low-risk, reversible fixes
qualify; the server enforces that, not just the UI. Every automatic run uses the same path as a manual approval:

1. A signed command goes to the agent.
2. The agent re-plans and refuses if the system changed.
3. On failure it rolls back.
4. The fix can be undone from the Fixes tab.

Each finding gets one attempt per 24 hours so a failing fix can't loop, and every run is audited as `auto-policy`.

## Data handling

The inventory leaves the host, so it never contains a secret value:

* **Environment variables:** reduced to names ("`OPENAI_API_KEY` is set").
* **URLs:** lose any `user:password@` and query string.
* **Command lines:** secret-looking arguments become `[redacted]`.
* **MCP config env:** only variable names, plus `*_PATH` values for memory tools.
* **Memory scans:** return the reasons for a match, never file content.
* **Fix records:** the config-pinning fix records hashes and paths, never config content.

Tests assert all of this with planted fake tokens.

## Tests

* `tests/test_agents.py`: inventory, posture, memory scan, rules engine, both fixes (apply, revert, refusal), all using made-up fixtures of a Mac and a Linux server.
* `tests/agents_e2e.py`: a real console over pinned TLS with two enrolled agents. Covers inventory push, rule toggles and custom-rule validation, auto-fix eligibility, the typed gate, signed delivery, cooldown and audit.
* Both run on Python 3.13 and 3.9.
