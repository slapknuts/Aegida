"""Search across hosts: AI agents, model files, network AI services, open findings and the control catalog.

Pure: build_index() turns what the console already stores into flat items; search() filters them.
Query = free words (all must match somewhere) plus filters, e.g.
    ollama host:srv-01          unsafe:true format:pickle        control:AGT-01 grade:F
    ref:LLM06 (follows the LLM Top 10 2025 <-> 2026 renumbering)  atlas:AML.T0051  scope:lan  severity:high
Unknown filters are treated as words, so "http://x" still searches.
"""
from __future__ import annotations

import re

from . import catalog

FILTERS = {"host", "kind", "model", "format", "unsafe", "control", "ref", "atlas", "grade", "scope", "severity",
           "type", "auth"}
TYPES = ("agent", "model", "service", "router", "finding", "control")
MAX_Q = 200
TOKEN = re.compile(r'(\w+):"([^"]*)"|(\w+):(\S+)|"([^"]*)"|(\S+)')


def parse(q: str) -> tuple[list[str], dict[str, list[str]]]:
    words, filt = [], {}
    for m in TOKEN.finditer((q or "")[:MAX_Q]):
        k, v = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        if k and k.lower() in FILTERS:
            filt.setdefault(k.lower(), []).append(v.lower())
        else:
            w = m.group(5) if m.group(5) is not None else (m.group(6) or f"{k}:{v}")
            if w:
                words.append(w.lower())
    return words, filt


def _refs_of(check_or_finding_refs) -> list[str]:
    out = []
    for r in check_or_finding_refs or []:
        nid = catalog.normalize_ref(str(r))
        out += [nid.lower(), *(x.lower() for x in catalog.crosswalk(nid))]
    return out


def build_index(hosts: list[dict], findings: list[dict]) -> list[dict]:
    """hosts: [{'agent_id', 'hostname', 'inventory'}] as /api/ui/ai-agents builds them; findings: open findings."""
    items: list[dict] = []
    for h in hosts:
        inv = h.get("inventory") or {}
        hn = h.get("hostname") or inv.get("host") or ""
        for a in inv.get("agents") or []:
            p = a.get("posture") or {}
            bad = [c for c in p.get("checks") or [] if c.get("status") in ("fail", "warn") and not c.get("disabled")]
            loaded = [m.get("name") for m in ((a.get("memory") or {}).get("models") or {}).get("loaded") or []]
            installed = (((a.get("memory") or {}).get("models") or {}).get("installed") or {}).get("models") or []
            roles = [r.get("model") for r in (a.get("team") or {}).get("roles") or []]
            models = [m for m in loaded + list(installed) + roles if m]
            items.append({
                "type": "agent", "title": a.get("name"), "host": hn, "agent_id": h.get("agent_id"), "id": a.get("id"),
                "sub": f"{a.get('kind', '')} · grade {p.get('grade', '?')}" + (" · running" if a.get("running") else ""),
                "f": {"host": [hn.lower()], "kind": [str(a.get("kind", "")).lower()], "grade": [str(p.get("grade", "")).lower()],
                      "model": [m.lower() for m in models],
                      "control": sorted({x.lower() for c in bad for x in c.get("controls") or []}),
                      "ref": sorted({r for c in bad for r in _refs_of(c.get("refs"))}),
                      "auth": [str(a.get("auth", "")).lower()]},
                "text": " ".join(str(x) for x in [a.get("name"), a.get("kind"), a.get("exe"), a.get("cmd"),
                                                  a.get("cwd"), (a.get("container") or {}).get("image"), *models,
                                                  *(t.get("name") for t in a.get("tools") or []),
                                                  *(c.get("title") for c in bad)] if x).lower()})
        for m in inv.get("models") or []:
            name = m.get("name") or (m.get("path") or "").rsplit("/", 1)[-1]
            bits = [m.get("format"), m.get("params"), m.get("quant"), m.get("owner")]
            items.append({
                "type": "model", "title": name, "host": hn, "agent_id": h.get("agent_id"), "path": m.get("path"),
                "sub": " · ".join(str(b) for b in bits if b) + (" · loaded" if m.get("loaded") else "")
                       + (" · UNSAFE" if m.get("unsafe") else ""),
                "unsafe": m.get("unsafe"),
                "f": {"host": [hn.lower()], "format": [str(m.get("format", "")).lower()], "model": [name.lower()],
                      "unsafe": ["true" if m.get("unsafe") else "false"],
                      "control": ["sup-03"] if m.get("unsafe") else []},
                "text": " ".join(str(x) for x in [name, m.get("path"), m.get("arch"), m.get("repo"), *bits,
                                                  *(m.get("unsafe") or [])] if x).lower()})
        for s in inv.get("network_ai") or []:
            items.append({
                "type": "service", "title": f"{s.get('product')} at {s.get('ip')}:{s.get('port')}", "host": hn,
                "agent_id": h.get("agent_id"),
                "sub": f"{s.get('scope')} · {'no login' if s.get('auth') == 'none' else s.get('auth')}"
                       + (f" · {s['name']}" if s.get("name") else "") + f" · seen from {hn}",
                "f": {"host": [hn.lower(), str(s.get("name") or "").lower(), str(s.get("ip"))],
                      "scope": [str(s.get("scope", "")).lower()], "auth": [str(s.get("auth", "")).lower()],
                      "model": [str(x).lower() for x in s.get("models") or []],
                      "control": ["acc-06", "acc-01"] if s.get("auth") == "none" else []},
                "text": " ".join(str(x) for x in [s.get("product"), s.get("ip"), s.get("port"), s.get("name"),
                                                  s.get("detail"), *(s.get("models") or [])] if x).lower()})
    seen_routers = set()
    for h in hosts:
        for r in (h.get("inventory") or {}).get("routers") or []:
            if r.get("ip") in seen_routers:
                continue
            seen_routers.add(r.get("ip"))
            name = " ".join(x for x in [r.get("vendor"), r.get("model")] if x) or r.get("os") or "Router"
            items.append({
                "type": "router", "title": f"{name} ({r.get('ip')})", "host": h.get("hostname") or "", "ip": r.get("ip"),
                "sub": " · ".join(x for x in [r.get("role"), r.get("os"), r.get("firmware"),
                                              "UPnP on" if r.get("upnp") else None,
                                              f"{len(r.get('issues') or [])} issues" if r.get("issues") else None] if x),
                "f": {"host": [str(r.get("ip")), str(r.get("name") or "").lower()], "kind": ["router"],
                      "model": [str(r.get("model") or "").lower()]},
                "text": " ".join(str(x) for x in [name, r.get("ip"), r.get("os"), r.get("firmware"), r.get("role"),
                                                  r.get("name"), "router", *(i["title"] for i in r.get("issues") or [])] if x).lower()})
    for f in findings:
        ev = f.get("evidence") or {}
        ctrls = [str(x).lower() for x in ev.get("controls") or []]
        mitre = [str(x).lower() for x in f.get("mitre") or []]
        refs = _refs_of(ev.get("frameworks")) + mitre
        items.append({
            "type": "finding", "title": f.get("title"), "host": f.get("hostname") or f.get("host") or "",
            "agent_id": f.get("agent_id"), "id": f.get("id"),
            "sub": f"{f.get('severity')} · {f.get('category')}" + (f" · {', '.join(ev['controls'][:3])}" if ctrls else ""),
            "f": {"host": [str(f.get("hostname") or f.get("host") or "").lower()],
                  "severity": [str(f.get("severity", "")).lower()], "control": ctrls, "ref": refs,
                  "atlas": mitre, "kind": [str(f.get("category", "")).lower()],
                  "unsafe": ["true"] if str(f.get("key", "")).startswith("unsafe_pickle:") else [],
                  "scope": [str(ev.get("scope", "")).lower()] if ev.get("scope") else []},
            "text": " ".join(str(x) for x in [f.get("title"), f.get("category"), f.get("key"),
                                              ev.get("path"), ev.get("why"), *ctrls] if x).lower()})
    for c in (catalog.summary().get("controls") or []):
        refs = [x.lower() for v in (c.get("refs") or {}).values() for x in v]
        items.append({
            "type": "control", "title": f"{c['id']} {c.get('name', '')}", "id": c["id"], "host": "",
            "sub": f"{c.get('family', '')} · {c.get('type', '')}",
            "f": {"control": [c["id"].lower()], "ref": refs + [x.lower() for r in refs for x in catalog.crosswalk(r)],
                  "atlas": [r for r in refs if r.startswith("aml.")]},
            "text": " ".join(str(x) for x in [c["id"], c.get("name"), c.get("objective"), c.get("family"),
                                              *(t["name"] for t in c.get("tools") or [])] if x).lower()})
    return items


def _match_filter(item: dict, key: str, wants: list[str]) -> bool:
    if key == "type":
        return item["type"] in wants
    vals = item["f"].get(key)
    if vals is None:
        return False
    for w in wants:
        if key in ("control", "grade", "severity", "scope", "unsafe", "auth", "format", "kind"):
            if w not in vals:
                return False
        elif key in ("ref", "atlas"):
            want = {catalog.normalize_ref(w.upper()).lower(), w}
            want |= {x.lower() for x in catalog.crosswalk(w.upper())}
            if not (want & set(vals) or any(v.startswith(w + ".") for v in vals)):
                return False
        elif not any(w in v for v in vals):         # host, model: substring
            return False
    return True


def search(items: list[dict], q: str, limit: int = 200) -> dict:
    words, filt = parse(q)
    if not words and not filt:
        return {"q": q, "groups": {}, "total": 0}
    hits = []
    for it in items:
        if not all(_match_filter(it, k, v) for k, v in filt.items()):
            continue
        if not all(w in it["text"] or w in (it["title"] or "").lower() for w in words):
            continue
        why = [f"{k}:{','.join(v)}" for k, v in filt.items()] + [f'"{w}"' for w in words if w in (it["title"] or "").lower()]
        score = sum(3 for w in words if w in (it["title"] or "").lower()) + (2 if it["type"] != "control" else 0)
        hits.append((score, {k: v for k, v in it.items() if k not in ("f", "text")} | {"why": " ".join(why)[:120]}))
    hits.sort(key=lambda h: -h[0])
    groups: dict[str, list] = {t: [] for t in TYPES}
    for _, h in hits[:limit]:
        groups[h["type"]].append(h)
    return {"q": q, "groups": {k: v for k, v in groups.items() if v}, "total": len(hits),
            "truncated": len(hits) > limit}
