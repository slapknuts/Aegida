"""Request validation for the console's API, before any route runs.

Every /api/ui route has a field list (type, length, allowed values). Anything else is refused: unknown fields,
wrong types, oversize strings, values outside a fixed list. Then free-text fields are screened for SQL injection
and prompt injection (aegida_agent.injection); a hit is refused and recorded (server.py: App.record_attack).

Secrets (passwords, TOTP codes, tickets) are checked for type and length only: a password may legitimately
contain "' OR 1=1 --", and secrets are never scanned, logged or echoed.

Agent routes (/api/agent/*) are checked for structure and size only. Their content is meant to contain hostile text
(that is what Aegida reports on), so it is tagged on the way in (db.ingest) rather than refused here.

The SQL itself was already safe: every query binds values with "?" (tests/test_sql_safety.py keeps it that way).
This layer stops malformed or hostile input at the door, records it, and slows down whoever sends it.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qs

from aegida_agent import injection

ID = r"[A-Za-z0-9_.:-]{1,64}"
HEX = r"[0-9a-f]{1,64}"
WORD = r"[A-Za-z0-9_ -]{1,64}"
ADDR = r"[A-Za-z0-9.:/\[\]-]{1,100}"     # local_ai.check_address decides what is allowed
USER = r"[A-Za-z0-9_.@-]{1,64}"

# field: (type, max length, regex or tuple of allowed values or None, kind)
#   kind "text" = screened for injection; "secret" = never scanned/logged; "plain" = format-checked only
S = lambda n=200, rx=None, kind="plain": ("str", n, rx, kind)  # noqa: E731
B = ("bool", 0, None, "plain")
N = ("num", 0, None, "plain")
ANY = ("any", 0, None, "plain")                 # nested data checked by the route itself (rules.validate)

UI_POST: dict[str, dict] = {
    "/api/ui/setup": {"username": S(64, USER), "password": S(256, kind="secret")},
    "/api/ui/login": {"username": S(64, USER, "text"), "password": S(256, kind="secret")},
    "/api/ui/login/password": {"ticket": S(128, kind="secret"), "password": S(256, kind="secret")},
    "/api/ui/login/mfa-setup": {"ticket": S(128, kind="secret"), "code": S(12, r"[0-9 ]{6,12}", "secret")},
    "/api/ui/login/mfa": {"ticket": S(128, kind="secret"), "code": S(12, r"[0-9 ]{6,12}", "secret")},
    "/api/ui/me/password": {"current": S(256, kind="secret"), "new": S(256, kind="secret")},
    "/api/ui/users/create": {"username": S(64, USER), "role": S(16, ("admin", "viewer")),
                             "duration": S(10, ("1h", "24h", "7d", "permanent", "")), "note": S(300, kind="text"),
                             "temporary": B},
    "/api/ui/users/action": {"id": S(64, ID), "op": S(16, ("disable", "enable", "delete", "reset", "unlock", "extend")),
                             "duration": S(10, ("1h", "24h", "7d", "permanent", "")), "confirm": S(32, WORD)},
    "/api/ui/logout": {},
    "/api/ui/enroll-code": {},
    "/api/ui/command": {"agent_id": S(64, ID), "type": S(32, WORD)},
    "/api/ui/approve": {"agent_id": S(64, ID), "finding_id": S(80, ID), "confirm": S(64, r"[A-Za-z0-9_ .,+-]{1,64}")},
    "/api/ui/restore": {"agent_id": S(64, ID), "qid": S(64, ID), "confirm": S(32, WORD)},
    "/api/ui/revert-fix": {"agent_id": S(64, ID), "rid": S(64, ID), "confirm": S(32, WORD)},
    "/api/ui/router-known": {"agent_id": S(64, ID), "router_ip": S(64, r"[0-9a-fA-F.:]{2,64}"),
                             "mac": S(17, r"[0-9a-fA-F:]{17}"), "known": B},
    "/api/ui/finding-status": {"agent_id": S(64, ID), "finding_id": S(80, ID),
                               "status": S(16, ("open", "dismissed", "actioned", "resolved")), "note": S(500, kind="text")},
    # conditions are not screened: a rule that detects "ignore previous instructions" must contain it
    "/api/ui/rules/save": {"id": S(64, ID), "title": S(200, kind="text"), "status": S(16, WORD),
                           "applies_to": S(32, WORD), "conditions": ANY, "advice": S(500, kind="text"),
                           "enabled": B, "refs": ANY, "controls": ANY},
    "/api/ui/rules/delete": {"id": S(64, ID)},
    "/api/ui/rules/toggle": {"id": S(64, ID), "enabled": B},
    "/api/ui/autofix": {"fix_id": S(80, ID), "enabled": B, "confirm": S(32, WORD)},
    "/api/ui/local-ai/answer": {"answer": S(8, ("no", "later"))},
    "/api/ui/local-ai/find": {"address": S(100, ADDR)},
    "/api/ui/local-ai/allow": {"address": S(100, ADDR), "model": S(200), "explain": B, "monitor": B, "alert": B},
    "/api/ui/local-ai/off": {},
    "/api/ui/local-ai/explain": {"agent_id": S(64, ID), "finding_id": S(80, ID)},
    "/api/ui/local-ai/brief": {},
    "/api/ui/delete-agent": {"agent_id": S(64, ID), "confirm": S(32, WORD)},
    "/api/ui/revoke": {"agent_id": S(64, ID), "password": S(256, kind="secret"), "ticket": S(128, kind="secret")},
}
UI_GET: dict[str, dict] = {
    "/api/ui/findings": {"agent": S(64, ID), "category": S(32, WORD), "status": S(16, ("open", "dismissed", "actioned", "resolved", "all")),
                         "new": S(1, ("0", "1")), "present": S(1, ("0", "1"))},
    # not screened: searching your own findings for attack text ("union select") is normal, and search
    # runs in Python over already-loaded rows, never in SQL or a model
    "/api/ui/search": {"q": S(8000)},          # the route cuts it to search.MAX_Q
    "/api/ui/shells": {"hours": S(4, r"\d{1,4}")},
    "/api/ui/attacks": {},
    "/api/ui/local-ai": {},
    "/api/ui/local-ai/note": {"agent": S(64, ID), "finding": S(80, ID)},
}
AGENT_POST_LIMITS = {          # path: (required top-level list key or None, max items)
    "/api/agent/report": ("findings", 20000),
    "/api/agent/ai-inventory": ("agents", 2000),
    "/api/agent/shells": ("sessions", 5000),
    "/api/agent/frontdoor": (None, 0),
    "/api/agent/result": (None, 0),
    "/api/agent/enroll": (None, 0),
}


class Rejected(Exception):
    def __init__(self, message: str, field: str = "", reasons: list[str] | None = None, attack: bool = False,
                 excerpt: str = ""):
        super().__init__(message)
        self.field, self.reasons, self.attack, self.excerpt = field, reasons or [], attack, excerpt


def _check_fields(spec: dict, data: dict, where: str) -> None:
    if not isinstance(data, dict):
        raise Rejected(f"{where}: expected a JSON object")
    unknown = sorted(set(data) - set(spec))
    if unknown:
        raise Rejected(f"{where}: unexpected field(s): {', '.join(unknown[:5])}")
    for name, value in data.items():
        typ, maxlen, allowed, kind = spec[name]
        if typ == "any" or value is None:
            continue
        if typ == "bool":
            if not isinstance(value, bool):
                raise Rejected(f"{where}: {name} must be true or false", name)
            continue
        if typ == "num":
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise Rejected(f"{where}: {name} must be a number", name)
            continue
        if not isinstance(value, str):
            raise Rejected(f"{where}: {name} must be text", name)
        if len(value) > maxlen:
            raise Rejected(f"{where}: {name} is too long (max {maxlen})", name)
        if "\x00" in value:
            raise Rejected(f"{where}: {name} contains a NUL byte", name, ["NUL byte"], attack=True)
        if kind == "secret":
            continue
        if kind == "text":
            why = injection.sqli(value)
            kind_label = "SQL injection"
            if not why:
                why, kind_label = injection.prompt_injection(value), "prompt injection"
            if why:
                raise Rejected(f"rejected: {name} looks like a {kind_label} attempt", name, why, attack=True,
                               excerpt=value[:120])
        if isinstance(allowed, tuple) and value not in allowed:
            why = injection.sqli(value) or injection.prompt_injection(value)
            raise Rejected(f"{where}: {name} must be one of {', '.join(a for a in allowed if a)}", name, why,
                           attack=bool(why), excerpt=value[:120])
        if isinstance(allowed, str) and value and not re.fullmatch(allowed, value):
            # a format failure that is ALSO an injection payload is an attack, not a typo
            why = injection.sqli(value) or injection.prompt_injection(value)
            raise Rejected(f"{where}: {name} has an invalid format", name, why, attack=bool(why), excerpt=value[:120])


def ui_post(path: str, body) -> None:
    spec = UI_POST.get(path)
    if spec is None:
        return                       # unknown route: the router answers 404
    _check_fields(spec, body, path)


def ui_get(path: str, query: str) -> None:
    spec = UI_GET.get(path)
    qs = parse_qs(query or "", keep_blank_values=True)
    if spec is None:
        if qs:
            raise Rejected(f"{path}: takes no query parameters")
        return
    if any(len(v) > 1 for v in qs.values()):
        raise Rejected(f"{path}: repeated query parameter")
    _check_fields(spec, {k: v[0] for k, v in qs.items()}, path)


def agent_post(path: str, body) -> None:
    if not isinstance(body, dict):
        raise Rejected(f"{path}: expected a JSON object")
    key, cap = AGENT_POST_LIMITS.get(path, (None, 0))
    if key:
        items = body.get(key)
        if items is not None and not isinstance(items, list):
            raise Rejected(f"{path}: {key} must be a list")
        if items and len(items) > cap:
            raise Rejected(f"{path}: too many {key} ({len(items)} > {cap})")
        if items and not all(isinstance(i, dict) for i in items):
            raise Rejected(f"{path}: every entry in {key} must be an object")
    if path == "/api/agent/enroll":
        for f in ("code", "hostname", "os", "version"):
            v = body.get(f)
            if v is not None and (not isinstance(v, str) or len(v) > 200 or "\x00" in v):
                raise Rejected(f"{path}: bad {f}", f)
