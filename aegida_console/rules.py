"""Posture rules for AI agents, evaluated in the console.

Built-in rules are computed by the agent (aegida_agent/agent_inventory.py) and arrive as checks.
The console can switch built-in rules off, and add custom rules. A custom rule is DATA, not code:

    {"id": "r_ab12cd", "title": "No agent may run as root", "status": "fail" | "warn" | "info",
     "applies_to": "any" | <agent kind>, "advice": "...", "refs": ["ASI03"], "enabled": true,
     "conditions": [{"field": "user", "op": "equals", "value": "root"}, ...]}      (all conditions must hold)

Custom rules can only read the inventory the agents already send. They can't run commands, read
files or reach the network, so adding a rule can never change a machine.
"""
from __future__ import annotations

import re
import secrets

from aegida_agent.agent_inventory import BUILTIN_RULES, WEIGHTS, grade_of


def _stores(a):
    return (a.get("memory") or {}).get("stores") or []


# field -> (description, extractor). Extractors return a scalar or a list (list = "any element").
FIELDS = {
    "name": ("Agent name", lambda a: a.get("name")),
    "kind": ("Kind (model_server, chat_ui, ai_app, coding_agent, desktop_agent, orchestrator)", lambda a: a.get("kind")),
    "host": ("Host name", lambda a: a.get("host")),
    "user": ("Account it runs as", lambda a: a.get("user") or ""),
    "auth": ("Built-in authentication (none, login, unknown, n/a)", lambda a: a.get("auth")),
    "running": ("Running now (true/false)", lambda a: bool(a.get("running"))),
    "listen_scope": ("Where it listens (localhost, tailnet, lan, all, container)", lambda a: [l["scope"] for l in a.get("listens") or []]),
    "listen_port": ("Listening port", lambda a: [l["port"] for l in a.get("listens") or []]),
    "public": ("Published to the internet (true/false)", lambda a: any(p.get("public") for p in a.get("published") or [])),
    "connects_scope": ("Where it connects (localhost, tailnet, lan, internet)", lambda a: [e["scope"] for e in a.get("connects_to") or []]),
    "connects_port": ("Port it connects to", lambda a: [e["port"] for e in a.get("connects_to") or []]),
    "tool_name": ("MCP tool name", lambda a: [t["name"] for t in a.get("tools") or []]),
    "tool_capability": ("Tool capability (shell, filesystem, browser, web, code_host, database, messaging, cloud, memory)",
                        lambda a: [c for t in a.get("tools") or [] for c in t["capabilities"]]),
    "tool_unpinned": ("Has an unpinned tool package (true/false)", lambda a: any(t.get("pinned") is False for t in a.get("tools") or [])),
    "tool_count": ("Number of tools", lambda a: len(a.get("tools") or [])),
    "container_image": ("Container image", lambda a: (a.get("container") or {}).get("image") or ""),
    "container_network": ("Container network mode", lambda a: (a.get("container") or {}).get("network") or ""),
    "credential_name": ("Credential env var name it holds", lambda a: (a.get("env") or {}).get("secrets_set") or []),
    "memory_kind": ("Memory store kind (instructions, memory, history, database, models)", lambda a: [s["kind"] for s in _stores(a)]),
    "memory_mb": ("Memory/history size in MB (excluding models)",
                  lambda a: round(sum(s["bytes"] for s in _stores(a) if s["kind"] != "models") / 1e6, 1)),
    "memory_poisoned": ("Memory contains planted instructions (true/false)", lambda a: any(s.get("poisoned") for s in _stores(a))),
    "memory_other_readable": ("Memory readable by other accounts (true/false)", lambda a: any(s.get("other_readable") for s in _stores(a) if s["kind"] != "models")),
    "role_model": ("Model used by any of its roles (your own apps)", lambda a: [r["model"] for r in (a.get("team") or {}).get("roles") or []]),
    "role_count": ("Number of agent roles (your own apps)", lambda a: len((a.get("team") or {}).get("roles") or [])),
    "team_tool": ("Tool available to its roles (your own apps)", lambda a: [t["name"] for t in (a.get("team") or {}).get("tools") or []]),
    "ungated_tool": ("Tool that runs without approval (your own apps)", lambda a: [t["name"] for t in (a.get("team") or {}).get("tools") or [] if not t.get("gated")]),
    "ram_mb": ("RAM in use (MB)", lambda a: round(((a.get("memory") or {}).get("runtime") or {}).get("rss_bytes") or 0) / 1e6),
    "failing_control": ("Control ID of a failing or warning check (e.g. AGT-01, from the AI Risk Repository)",
                        lambda a: sorted({x for c in (a.get("posture") or {}).get("checks") or []
                                          if c.get("status") in ("fail", "warn") and not c.get("disabled")
                                          for x in c.get("controls") or []})),
    "context_window": ("Largest loaded model context window (tokens)",
                       lambda a: max([m.get("context_length") or 0 for m in (((a.get("memory") or {}).get("models") or {}).get("loaded") or [])] or [0])),
}
OPS = {
    "equals": "equals", "not_equals": "does not equal", "contains": "contains", "not_contains": "does not contain",
    "matches": "matches regex", "gt": "greater than", "lt": "less than", "is_true": "is true", "is_false": "is false",
}
KINDS = ["any", "model_server", "chat_ui", "ai_app", "coding_agent", "desktop_agent", "orchestrator", "memory_system"]
NESTED_QUANT = re.compile(r"\([^)]*[+*][^)]*\)[+*{]")


class RuleError(ValueError):
    pass


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        raise RuleError(f"'{v}' is not a number")


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("true", "1", "yes")


def validate(rule: dict) -> dict:
    """Clean a rule from the GUI; raises RuleError with a readable message."""
    title = str(rule.get("title") or "").strip()[:120]
    if not title:
        raise RuleError("give the rule a title")
    status = rule.get("status")
    if status not in ("fail", "warn", "info"):
        raise RuleError("status must be fail, warn or info")
    applies = rule.get("applies_to") or "any"
    if applies not in KINDS:
        raise RuleError("unknown agent kind")
    conds = []
    for c in (rule.get("conditions") or [])[:8]:
        f, op, v = c.get("field"), c.get("op"), str(c.get("value", ""))[:200]
        if f not in FIELDS:
            raise RuleError(f"unknown field {f}")
        if op not in OPS:
            raise RuleError(f"unknown operator {op}")
        if op in ("gt", "lt"):
            _num(v)
        if op == "matches":
            if len(v) > 100 or NESTED_QUANT.search(v):
                raise RuleError("regex too long or too complex (no nested repeats)")
            try:
                re.compile(v)
            except re.error as e:
                raise RuleError(f"bad regex: {e}")
        conds.append({"field": f, "op": op, "value": v})
    if not conds:
        raise RuleError("add at least one condition")
    rid = rule.get("id")
    if not (isinstance(rid, str) and re.fullmatch(r"r_[0-9a-f]{8}", rid)):
        rid = "r_" + secrets.token_hex(4)
    return {"id": rid, "title": title, "status": status, "applies_to": applies, "conditions": conds,
            "advice": str(rule.get("advice") or "")[:500], "enabled": bool(rule.get("enabled", True)),
            "refs": [str(r)[:60] for r in (rule.get("refs") or [])][:6],
            "controls": [c for c in (str(x).strip().upper()[:12] for x in (rule.get("controls") or []))
                         if re.fullmatch(r"[A-Z]{3}-\d{2}", c)][:6]}


def _match(val, op, want) -> bool:
    vals = val if isinstance(val, list) else [val]
    if op == "is_true":
        return bool(val) if not isinstance(val, list) else bool(val)
    if op == "is_false":
        return not val
    if op in ("gt", "lt"):
        w = _num(want)
        nums = [x for x in vals if isinstance(x, (int, float)) and not isinstance(x, bool)]
        return any(x > w for x in nums) if op == "gt" else any(x < w for x in nums)
    sv = [str(x).lower() for x in vals]
    w = str(want).lower()
    if isinstance(val, bool):
        sv = ["true" if val else "false"]
    if op == "equals":
        return w in sv
    if op == "not_equals":
        return w not in sv
    if op == "contains":
        return any(w in x for x in sv)
    if op == "not_contains":
        return not any(w in x for x in sv)
    if op == "matches":
        rx = re.compile(want, re.I)
        return any(rx.search(str(x)) for x in vals)
    return False


def evaluate(agent: dict, rule: dict) -> dict | None:
    if not rule.get("enabled", True):
        return None
    if rule["applies_to"] != "any" and agent.get("kind") != rule["applies_to"]:
        return None
    for c in rule["conditions"]:
        try:
            if not _match(FIELDS[c["field"]][1](agent), c["op"], c["value"]):
                return None
        except (RuleError, re.error, KeyError, TypeError):
            return None
    why = " and ".join(f"{c['field']} {OPS[c['op']]}" + ("" if c["op"] in ("is_true", "is_false") else f" {c['value']}")
                       for c in rule["conditions"])
    return {"id": rule["id"], "title": rule["title"], "status": rule["status"],
            "detail": (rule.get("advice") + " " if rule.get("advice") else "") + f"(custom rule: {why})",
            "refs": rule.get("refs") or [], "controls": rule.get("controls") or [], "source": "custom"}


def apply(inv: dict, disabled: set[str], custom: list[dict]) -> dict:
    """Recompute every agent's posture with built-ins switched off and custom rules added."""
    grades = {g: 0 for g in "ABCDF"}
    for a in inv.get("agents") or []:
        p = a.get("posture") or {"checks": []}
        checks = [dict(c, disabled=True) if c["id"] in disabled else c for c in p["checks"] if c.get("source") != "custom"]
        checks += [r for r in (evaluate(a, rule) for rule in custom) if r]
        live = [c for c in checks if not c.get("disabled")]
        pts = max(0, 100 - sum(WEIGHTS.get(c["status"], 0) for c in live))
        a["posture"] = {"score": pts, "grade": grade_of(pts), "checks": checks,
                        "fails": sum(c["status"] == "fail" for c in live), "warns": sum(c["status"] == "warn" for c in live)}
        grades[a["posture"]["grade"]] += 1
    if "summary" in inv:
        inv["summary"]["grades"] = grades
    return inv


def catalog() -> dict:
    return {"builtin": BUILTIN_RULES, "fields": {k: v[0] for k, v in FIELDS.items()}, "ops": OPS, "kinds": KINDS}
