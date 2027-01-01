"""Static analysis of your own AI apps: which agent roles they define, which model each role uses, which tools
each role can call, and which guardrails the code has. Reads source only (never runs or imports it).

Recognised patterns (plain Python conventions, no framework needed):
  FAST_MODEL = "bonsai-2:9b"                      a role ("fast") and its model
  REASONING_MODEL = STRONG_MODEL                  an alias (resolved)
  GRADER_MODEL = router.STRONG_MODEL              a cross-module alias (resolved)
  MODEL = "bookapp-author"                        the app's main role
  TIER_MODELS = {"fast": FAST_MODEL, ...}         role names for chat tiers
  skills/*.py with SKILL = {"name": ...}          tools
  GATED_SKILLS = {...}                            tools that need human approval per call
  SANDBOX_SKILLS = {...} / SANDBOX_TIERS = {...}  tools confined to a container / roles allowed to use them
  DEFAULT_ENABLED_SKILLS = [...]                  tools on by default
  prompts/*.md, skills/*/SKILL.md                 role prompts and prompt skills
  "/editor": cmd_editor                           command entry points
"""
from __future__ import annotations

import os
import re
from pathlib import Path

MODEL_CONST = re.compile(r"^([A-Z][A-Z0-9_]*MODEL|MODEL)\s*=\s*(?:\"([^\"\n]+)\"|'([^'\n]+)'|([A-Za-z_][\w.]*))\s*(?:#.*)?$", re.M)
TIER_DICT = re.compile(r"^([A-Z][A-Z0-9_]*(?:TIER|ROLE)[A-Z0-9_]*MODELS?|[A-Z][A-Z0-9_]*MODELS)\s*=\s*\{(.*?)^\}", re.M | re.S)
DICT_ITEM = re.compile(r"[\"']([\w-]+)[\"']\s*:\s*([A-Za-z_][\w.]*|\"[^\"]+\"|'[^']+')")
SET_CONST = re.compile(r"^([A-Z][A-Z0-9_]*)\s*=\s*[\{\[\(]([^\}\]\)]*)[\}\]\)]", re.M)
JS_LIST = re.compile(r"(?:const|let|var)?\s*(DEFAULT_ENABLED_[A-Z_]*)\s*=\s*\[(.*?)\]", re.S)
ENDPOINT = re.compile(r"^(OLLAMA_[A-Z_]*|[A-Z_]*(?:LLM|MODEL|API)_(?:URL|BASE|HOST|ENDPOINT))\s*=.*?[\"'](https?://[^\"'\s]+)[\"']", re.M)
INT_CONST = re.compile(r"^([A-Z][A-Z0-9_]*(?:NUM_CTX|TOOL_ROUNDS[A-Z_]*|KEEP_ALIVE))\s*=\s*[\"']?([\w]+)[\"']?", re.M)
SKILL_NAME = re.compile(r"SKILL\s*=\s*\{.*?[\"']name[\"']\s*:\s*[\"']([\w-]+)[\"']", re.S)
SKILL_DESC = re.compile(r"[\"']description[\"']\s*:\s*\(?\s*[\"']([^\"']{0,200})", re.S)
SKILL_SOURCE = re.compile(r"[\"']source[\"']\s*:\s*[\"'](\w+)[\"']")
COMMAND = re.compile(r"[\"']/([a-z][\w-]*)[\"']\s*:\s*cmd_")
AI_HINT = re.compile(r"11434|/api/chat|/api/generate|ollama|openai|anthropic|chat/completions", re.I)
GUARDS = [
    ("approval for risky tools", re.compile(r"GATED_[A-Z_]*\s*=|approved_call_ids|require[sd]?_approval")),
    ("audit log", re.compile(r"\baudit_log\b|\bdef audit\(|AUDIT_LOG")),
    ("sandbox", re.compile(r"run_sandboxed|sandbox_client|sandbox-exec|SANDBOX_")),
    ("rate limiting", re.compile(r"RateLimiter|rate_limit")),
    ("file path allowlist", re.compile(r"is_safe_path|SENSITIVE_SUBPATHS|safe_read_file")),
    ("network egress audit", re.compile(r"net_audit_proxy")),
    ("content moderation", re.compile(r"\bdef moderate\(|moderation")),
    ("explicit context window", re.compile(r"num_ctx")),
]
RISKY_TOOL = re.compile(r"run_code|exec|shell|install|clone|import_|send_|email|browser|delete|write|deploy|ssh|payment", re.I)
PRIVATE_TOOL = re.compile(r"read_file|list_dir|search_knowledge|knowledge|kb|database|sql|memory|notes|mail|calendar", re.I)
WEB_IN_TOOL = re.compile(r"web_fetch|web_search|browser|fetch|scrape|search_github|search_huggingface|query_docs", re.I)
EGRESS_TOOL = re.compile(r"web_fetch|browser|send_|email|http|post|clone|install", re.I)
SKIP_DIRS = {"venv", ".venv", "node_modules", ".git", "__pycache__", "site-packages", "workspace", "logs", "tests", "evals",
             "worktrees", "backup", "build", "dist"}
SUBDIRS = ("core", "app", "src", "agents", "config", "server", "lib")


def _read(p: Path, limit=400_000) -> str:
    try:
        if p.stat().st_size > limit:
            return ""
        return p.read_text(errors="replace")
    except OSError:
        return ""


def _source_files(root: Path, cap=80):
    files = sorted(root.glob("*.py"))
    for sd in SUBDIRS:
        if (root / sd).is_dir():
            files += sorted((root / sd).glob("*.py"))
    return files[:cap]


def looks_like_ai_project(root: Path) -> bool:
    files = _source_files(root, 40)
    if not files:
        return False
    seen_ai = seen_model = False
    for f in files:
        t = _read(f, 300_000)
        seen_ai |= bool(AI_HINT.search(t))
        seen_model |= bool(MODEL_CONST.search(t))
        if seen_ai and seen_model:
            return True
    return False


def _names(body: str) -> list[str]:
    return re.findall(r"[\"']([\w-]+)[\"']", body)


def analyze_project(root: str) -> dict | None:
    R = Path(root)
    files = _source_files(R)
    if not files:
        return None
    texts = {f: _read(f) for f in files}
    consts: dict[str, tuple[str, str]] = {}          # NAME -> (raw value or alias, file stem)
    qualified: dict[str, str] = {}                     # module.NAME -> NAME key for cross-file aliases
    for f, t in texts.items():
        for m in MODEL_CONST.finditer(t):
            name = m.group(1)
            val = m.group(2) or m.group(3)
            alias = m.group(4)
            key = name if name != "MODEL" else f"MODEL@{f.stem}"
            if val is not None:
                if val.startswith(("/", "~", ".")) or " " in val or len(val) > 120:
                    continue
                consts[key] = ("v:" + val, f.stem)
            elif alias and alias not in ("None", "True", "False") and not alias.startswith(("os.", "Path", "str", "int")):
                consts[key] = ("a:" + alias, f.stem)
            qualified[f"{f.stem}.{name}"] = key

    def resolve(ref: str, depth=0):
        if depth > 6:
            return None
        if ref in consts:
            v = consts[ref][0]
        elif ref in qualified:
            return resolve(qualified[ref], depth + 1)
        elif "." in ref and ref.split(".")[-1] in consts:
            return resolve(ref.split(".")[-1], depth + 1)
        else:
            return None
        return v[2:] if v.startswith("v:") else resolve(v[2:], depth + 1)

    roles: dict[str, dict] = {}
    tier_names: dict[str, str] = {}                    # const key -> tier role name
    for f, t in texts.items():
        for m in TIER_DICT.finditer(t):
            for k, ref in DICT_ITEM.findall(m.group(2)):
                model = ref.strip("\"'") if ref[0] in "\"'" else resolve(ref)
                if model:
                    roles[k] = {"role": k, "model": model, "kind": "chat tier", "defined_in": f.name}
                    if ref[0] not in "\"'":
                        tier_names[ref.split(".")[-1]] = k
    for key, (raw, stem) in consts.items():
        model = resolve(key)
        if not model:
            continue
        base = key.split("@")[0]
        if base in tier_names:
            continue
        if base == "MODEL":
            rname = "main" if stem in ("config", "settings", "agent", "app", "main") else stem
        else:
            rname = base[:-len("_MODEL")].lower() if base.endswith("_MODEL") else base.lower()
        if any(r["model"] == model and r["role"] == rname for r in roles.values()):
            continue
        if rname in roles and roles[rname]["model"] == model:
            continue
        roles.setdefault(rname, {"role": rname, "model": model, "kind": "helper" if roles else "main", "defined_in": f"{stem}.py"})
    if not roles:
        return None

    alltext = "\n".join(texts.values())
    sk = R / "skills"
    prompt_skills = sorted(p.parent.name for p in (sk.glob("*/SKILL.md") if sk.is_dir() else []))
    prompts = sorted(p.stem for p in (R / "prompts").glob("*.md")) if (R / "prompts").is_dir() else []
    commands = sorted(set(COMMAND.findall(alltext)))
    sets = {}
    for m in SET_CONST.finditer(alltext):
        sets[m.group(1)] = set(_names(m.group(2)))
    for m in JS_LIST.finditer(alltext):
        sets[m.group(1)] = set(_names(m.group(2)))
    gated = set().union(*[v for k, v in sets.items() if "GATED" in k] or [set()])
    sandboxed = set().union(*[v for k, v in sets.items() if k.startswith("SANDBOX") and k.endswith(("SKILLS", "TOOLS"))] or [set()])
    sandbox_roles = set().union(*[v for k, v in sets.items() if k.startswith("SANDBOX") and k.endswith(("TIERS", "ROLES"))] or [set()])
    defaults = set().union(*[v for k, v in sets.items() if k.startswith("DEFAULT_ENABLED")] or [set()])

    tools = []
    if sk.is_dir():
        for f in sorted(sk.glob("*.py"))[:100]:
            if f.name.startswith("_"):
                continue
            t = _read(f, 200_000)
            m = SKILL_NAME.search(t)
            if not m:
                continue
            name = m.group(1)
            d = SKILL_DESC.search(t[m.start():m.start() + 3000])
            src = SKILL_SOURCE.search(t)
            tools.append({"name": name, "file": f.name, "description": (d.group(1) if d else "")[:200],
                          "gated": name in gated, "sandboxed": name in sandboxed, "default_on": name in defaults,
                          "source": src.group(1) if src else "builtin",
                          "risky": bool(RISKY_TOOL.search(name)), "private_data": bool(PRIVATE_TOOL.search(name)),
                          "reads_web": bool(WEB_IN_TOOL.search(name)), "egress": bool(EGRESS_TOOL.search(name))})
    for r in roles.values():
        if not tools:
            r["tools"] = []
        elif r["kind"] == "helper":
            r["tools"] = []                            # classifier/embedding/grader helpers don't get the tool list
        else:
            r["tools"] = [t["name"] for t in tools if not t["sandboxed"] or not sandbox_roles or r["role"] in sandbox_roles]

    # single-model apps: each role prompt (prompts/author.md ...) is a role running on the main model
    mains = [r for r in roles.values() if r["kind"] == "main"]
    if len(mains) == 1 and prompts:
        for pr in prompts:
            roles.setdefault(pr, {"role": pr, "model": mains[0]["model"], "kind": "prompt role",
                                  "defined_in": f"prompts/{pr}.md", "tools": list(mains[0].get("tools") or [])})
    if len(mains) == 1 and commands:
        mains[0]["entry_points"] = ["/" + c for c in commands]

    endpoints = {}
    for m in ENDPOINT.finditer(alltext):
        endpoints.setdefault(m.group(1), m.group(2))
    limits = {m.group(1): m.group(2) for m in INT_CONST.finditer(alltext)}
    guards = [g for g, rx in GUARDS if rx.search(alltext)]
    deep = list(texts.items())
    for f in R.rglob("*.py"):
        if len(deep) > 300:
            break
        if f in texts or any(part in SKIP_DIRS or part.startswith(".") for part in f.relative_to(R).parts[:-1]):
            continue
        deep.append((f, _read(f, 200_000)))
    web_code = sorted({str(f.relative_to(R)) for f, t in deep
                       if re.search(r"requests\.(get|post)\(|urlopen\(|httpx\.", t) and re.search(r"https?://(?!127\.|localhost)", t)})
    if web_code and not tools:
        for r in roles.values():
            r.setdefault("reaches_internet", True)
    order = {"main": 0, "chat tier": 1, "prompt role": 2, "helper": 3}
    return {"project": R.name, "path": str(R), "roles": sorted(roles.values(), key=lambda r: (order.get(r["kind"], 4), r["role"])),
            "tools": tools, "prompt_skills": prompt_skills, "prompts": prompts, "commands": commands[:40],
            "endpoints": endpoints, "limits": limits, "guardrails": guards, "web_code": web_code[:10],
            "sandbox_roles": sorted(sandbox_roles), "files_scanned": len(files)}


def candidate_dirs(homes: list[Path], extra: list[str] = ()) -> list[Path]:
    out = []
    skip = {"Library", "Applications", "Movies", "Music", "Pictures", "Public", "venv", ".Trash", "Desktop", "Downloads"}
    for h in homes:
        for base in [h, h / "Projects", h / "projects", h / "src", h / "code", h / "Documents"]:
            try:
                kids = [p for p in base.iterdir() if p.is_dir() and not p.name.startswith(".") and p.name not in skip]
            except OSError:
                continue
            out += kids[:150]
    for base in ("/srv", "/opt"):
        try:
            out += [p for p in Path(base).iterdir() if p.is_dir()][:50]
        except OSError:
            pass
    out += [Path(e) for e in extra if e]
    seen, uniq = set(), []
    for p in out:
        try:
            rp = p.resolve()
        except OSError:
            continue
        if rp not in seen:
            seen.add(rp)
            uniq.append(rp)
    return uniq


def discover_projects(homes: list[Path], running_dirs: list[str] = (), limit=40) -> list[dict]:
    res = []
    for d in candidate_dirs(homes, list(running_dirs)):
        if len(res) >= limit:
            break
        if not looks_like_ai_project(d):
            continue
        a = analyze_project(str(d))
        if a:
            res.append(a)
    return res


def norm_model(name: str) -> str:
    n = (name or "").strip()
    return n if ":" in n or "/" in n else f"{n}:latest"


def role_checks(proj: dict, installed: set[str] | None, loaded: set[str] | None, check) -> list[dict]:
    """Posture checks for an app's agent team. `check` is agent_inventory._check."""
    out = []
    tools = {t["name"]: t for t in proj["tools"]}
    risky_open = [t for t in proj["tools"] if t["risky"] and not t["gated"] and not t["sandboxed"]]
    risky_gated = [t for t in proj["tools"] if t["risky"] and (t["gated"] or t["sandboxed"])]
    if risky_open:
        out.append(check("role_tool_gating", "Risky tools run without your approval", "fail",
                         "These can act or send data without a human confirming: " + ", ".join(t["name"] for t in risky_open) +
                         ". Add them to the approval list (e.g. GATED_SKILLS) or confine them to a sandbox.",
                         ["ASI02", "LLM06", "ASI05"]))
    elif risky_gated:
        out.append(check("role_tool_gating", f"{len(risky_gated)} risky tools need approval or run sandboxed", "pass",
                         "Gated: " + ", ".join(t["name"] for t in risky_gated if t["gated"]) +
                         ("; sandboxed: " + ", ".join(t["name"] for t in risky_gated if t["sandboxed"]) if any(t["sandboxed"] for t in risky_gated) else ""),
                         []))
    # per role: untrusted web input + private data + a way out, all without approval
    worst = []
    for r in proj["roles"]:
        avail = [tools[n] for n in r.get("tools") or [] if n in tools and not tools[n]["gated"]]
        web = [t["name"] for t in avail if t["reads_web"]]
        priv = [t["name"] for t in avail if t["private_data"]]
        out_ = [t["name"] for t in avail if t["egress"]]
        if web and priv and out_:
            worst.append((r["role"], web, priv, out_, any(tools[n]["default_on"] for n in priv)))
    if worst:
        role, web, priv, out_, on = worst[0]
        out.append(check("role_trifecta", "A role can read the web, read private data and send data out, unapproved",
                         "fail" if on else "warn",
                         f"Role '{role}' (and {len(worst) - 1} more) has {', '.join(web)} (untrusted input), "
                         f"{', '.join(priv)} (private data) and {', '.join(out_)} (a way out) without approval. A page "
                         "could instruct it to read a file and send it out inside a URL. " +
                         ("Private-data tools are ON by default." if on else "The private-data tools are off by default, so this applies when you enable them.") +
                         " Gate the private-data tools, or block outbound URLs that carry query data. [heuristic]",
                         ["ASI01", "ASI02", "LLM01", "LLM02"]))
    imported = [t["name"] for t in proj["tools"] if t["source"] != "builtin"]
    if imported:
        out.append(check("role_imported_tools", "Tools imported from outside", "info",
                         "Installed from external repos: " + ", ".join(imported) + ". Review them like dependencies.", ["ASI04"]))
    if installed is not None:
        missing = [f"{r['role']} → {r['model']}" for r in proj["roles"] if norm_model(r["model"]) not in installed]
        if missing:
            out.append(check("role_models", "Roles point at models that aren't installed", "warn",
                             "; ".join(missing) + ". Those roles fail or fall back to something you didn't choose.", ["ASI08"]))
        else:
            out.append(check("role_models", "Every role's model is installed", "pass",
                             f"{len(proj['roles'])} roles, {len({r['model'] for r in proj['roles']})} distinct models.", []))
    if proj["guardrails"]:
        out.append(check("role_guardrails", "Guardrails found in the code", "pass", ", ".join(proj["guardrails"]) + ".", []))
    rounds = {k: v for k, v in proj["limits"].items() if "TOOL_ROUNDS" in k}
    if proj["tools"] and not rounds:
        out.append(check("role_tool_rounds", "No limit on tool-call loops found", "warn",
                         "Without a cap, a confused or hijacked agent can call tools indefinitely.", ["ASI08", "LLM10"]))
    return out
