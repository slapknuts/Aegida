"""The pinned AI Risk Repository catalog (rules/airisk/catalog.json): control names, framework refs, ATLAS, tools.

Loaded once, read-only. Refreshed only by hand with tools/sync_airisk.py, never fetched at runtime.
Aegida's own checks still use short refs ("LLM10", "ASI03", "AML.T0051"); ref_label() and crosswalk() turn those
into the catalog's full ids, including the LLM Top 10 2025 -> 2026 renumbering.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

PATH = Path(__file__).resolve().parent.parent / "rules" / "airisk" / "catalog.json"
SHORT_LLM = re.compile(r"^(LLM\d{2})(?::(\d{4}))?\b")
CONTROL_ID = re.compile(r"^[A-Z]{3}-\d{2}$")


@lru_cache(maxsize=1)
def load() -> dict:
    try:
        data = json.loads(PATH.read_text())
    except (OSError, ValueError):
        data = {}
    controls = {c["id"]: c for c in data.get("controls") or []}
    techniques = {t["id"]: t for t in (data.get("atlas") or {}).get("techniques") or []}
    mitigations = {m["id"]: m for m in (data.get("atlas") or {}).get("mitigations") or []}
    items = {}                                         # "LLM01:2025" -> (framework key, name)
    for key, fw in (data.get("frameworks") or {}).items():
        for iid, name in (fw.get("items") or {}).items():
            items[iid] = (key, name)
    # LLM 2025 <-> 2026: two items are the same risk when they share a name; else, the 2026 ids that the same
    # controls cite most often next to the 2025 id.
    by_name: dict[str, dict[str, str]] = {}
    for iid, (key, name) in items.items():
        if key in ("owasp_llm_2025", "owasp_llm_2026"):
            by_name.setdefault(name.lower(), {})[key] = iid
    cross: dict[str, set[str]] = {}
    for pair in by_name.values():
        if len(pair) == 2:
            a, b = pair["owasp_llm_2025"], pair["owasp_llm_2026"]
            cross.setdefault(a, set()).add(b)
            cross.setdefault(b, set()).add(a)
    for c in controls.values():
        r = c.get("refs") or {}
        for a in r.get("owasp_llm_2025") or []:
            if a not in cross:
                cross.setdefault(a, set()).update(r.get("owasp_llm_2026") or [])
    tools_by_control: dict[str, list[dict]] = {}
    for t in data.get("tools") or []:
        for cid in t.get("controls") or []:
            tools_by_control.setdefault(cid, []).append(t)
    return {"raw": data, "controls": controls, "techniques": techniques, "mitigations": mitigations,
            "items": items, "cross": {k: sorted(v) for k, v in cross.items()}, "tools": tools_by_control}


def available() -> bool:
    return bool(load()["controls"])


def control(cid: str) -> dict | None:
    return load()["controls"].get(cid)


def tools_for(cid: str) -> list[dict]:
    return list(load()["tools"].get(cid, []))


def atlas(tid: str) -> dict | None:
    return load()["techniques"].get(tid)


def normalize_ref(ref: str) -> str:
    """'LLM10 Unbounded Consumption' -> 'LLM10:2025' (Aegida's short refs are the 2025 list); others unchanged."""
    ref = (ref or "").strip()
    m = SHORT_LLM.match(ref)
    if m:
        return f"{m.group(1)}:{m.group(2) or '2025'}"
    return ref.split(" ")[0] if re.match(r"^(ASI\d{2}|AML\.[TM]\d{4}(\.\d{3})?)\b", ref) else ref


def crosswalk(ref: str) -> list[str]:
    """Same risk in the other edition of the LLM Top 10 ('LLM10:2025' -> ['LLM06:2026'])."""
    return list(load()["cross"].get(normalize_ref(ref), []))


def ref_label(ref: str) -> dict:
    """{'id', 'name', 'framework', 'url', 'also'} for one ref, as well as the catalog knows it."""
    d = load()
    rid = normalize_ref(ref)
    out = {"id": rid, "name": "", "framework": "", "url": "", "also": crosswalk(rid)}
    if rid in d["items"]:
        key, name = d["items"][rid]
        fw = (d["raw"].get("frameworks") or {}).get(key) or {}
        out.update(name=name, framework=fw.get("name", key), url=(fw.get("links") or {}).get(rid) or fw.get("url", ""))
    elif rid in d["techniques"]:
        out.update(name=d["techniques"][rid].get("name", ""), framework="MITRE ATLAS",
                   url=f"https://atlas.mitre.org/techniques/{rid}")
    elif rid in d["mitigations"]:
        out.update(name=d["mitigations"][rid].get("name", ""), framework="MITRE ATLAS",
                   url=f"https://atlas.mitre.org/mitigations/{rid}")
    return out


def controls_for_ref(ref: str) -> list[str]:
    """Control ids that cite this ref (directly, through the LLM crosswalk, or for ATLAS through a mitigation)."""
    d = load()
    want = {normalize_ref(ref), *crosswalk(ref)}
    mit_for_tech = {m["id"] for m in d["mitigations"].values() if want & set(m.get("techniques") or [])}
    out = []
    for cid, c in d["controls"].items():
        refs = {x for v in (c.get("refs") or {}).values() for x in v} | set(c.get("techniques") or [])
        if want & refs or mit_for_tech & refs:
            out.append(cid)
    return sorted(out)


def summary() -> dict:
    """What the GUI needs, sent once: control names and families, framework names, tools, versions, licence."""
    d = load()
    raw = d["raw"]
    return {
        "available": available(),
        "version": raw.get("version"), "atlas_version": raw.get("atlas_version"), "fetched": raw.get("fetched"),
        "source": raw.get("source"), "license": raw.get("license") or {},
        "families": raw.get("families") or {},
        "frameworks": {k: {"name": v.get("name"), "url": v.get("url")} for k, v in (raw.get("frameworks") or {}).items()},
        "controls": [{"id": c["id"], "family": c.get("family"), "name": c.get("name"), "objective": c.get("objective"),
                      "type": c.get("type"), "refs": c.get("refs") or {},
                      "tools": [{"name": t["name"], "url": t["url"], "what": t["what"]} for t in tools_for(c["id"])]}
                     for c in d["controls"].values()],
    }
