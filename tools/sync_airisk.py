#!/usr/bin/env python3
"""Refresh the pinned AI Risk Repository catalog (rules/airisk/catalog.json).

Run by hand when you want a newer copy; Aegida never fetches it at runtime.

    python3 tools/sync_airisk.py            # fetch, trim, write
    python3 tools/sync_airisk.py --check    # fetch and report what would change; write nothing

Source: https://airiskrepo.com (data from the MIT AI Risk Repository, CC BY 4.0, and MITRE ATLAS,
Apache 2.0). Only the hand-curated files are kept: controls.json, atlas.json and tools.json.
The site's model-generated files (risks.json, risk-controls.json, control-text.json) are left out
on purpose, so nothing Aegida shows as a reference was written by a language model.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

SITE = "https://airiskrepo.com"
FILES = ("controls", "atlas", "tools")
OUT = Path(__file__).resolve().parent.parent / "rules" / "airisk" / "catalog.json"
MAX_BYTES = 5_000_000


def fetch(name: str) -> tuple[dict, str]:
    req = urllib.request.Request(f"{SITE}/data/{name}.json", headers={"User-Agent": "aegida-catalog-sync"})
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise SystemExit(f"{name}.json is larger than {MAX_BYTES} bytes; refusing")
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def _s(v, n=600) -> str:
    return str(v or "")[:n]


def trim(controls: dict, atlas: dict, tools: dict) -> dict:
    fams = controls.get("families") or {}
    frameworks = {}
    for key, fw in (controls.get("frameworks") or {}).items():
        frameworks[key] = {"name": _s(fw.get("name"), 120), "url": _s(fw.get("url"), 300),
                           "items": {_s(k, 40): _s(v, 160) for k, v in (fw.get("items") or {}).items()},
                           "links": {_s(k, 40): _s(v, 300) for k, v in (fw.get("links") or {}).items()}}
    ctrls = []
    for c in controls.get("controls") or []:
        refs = {_s(k, 40): [_s(x, 60) for x in v] for k, v in (c.get("refs") or {}).items() if isinstance(v, list)}
        ctrls.append({"id": _s(c.get("id"), 12), "family": _s(c.get("family"), 8), "name": _s(c.get("name"), 120),
                      "objective": _s(c.get("objective")), "type": _s(c.get("type"), 20),
                      "lifecycle": [_s(x, 20) for x in c.get("lifecycle") or []],
                      "techniques": [_s(x, 20) for x in c.get("techniques") or []], "refs": refs})

    def _items(xs, keep):
        out = []
        for x in xs or []:
            if isinstance(x, dict):
                out.append({k: (x[k] if isinstance(x.get(k), list) else _s(x.get(k), 300)) for k in keep if k in x})
        return out

    return {
        "source": SITE,
        "fetched": time.strftime("%Y-%m-%d"),
        "version": _s(controls.get("version"), 40),
        "atlas_version": _s(atlas.get("version"), 40),
        "license": {"mit_ai_risk_repository": "CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)",
                    "mitre_atlas": "Apache 2.0 (https://www.apache.org/licenses/LICENSE-2.0)",
                    "attribution": "AI Risk Repository (airiskrepo.com), MIT AI Risk Repository, MITRE ATLAS"},
        "families": fams,
        "frameworks": frameworks,
        "controls": ctrls,
        "outside": [_s(x, 20) for x in controls.get("outside") or []],
        "atlas": {
            "tactics": _items(atlas.get("tactics"), ("id", "name")),
            "techniques": _items(atlas.get("techniques"), ("id", "name", "tactics", "maturity")),
            # the site keys mitigations by id, each with {technique id: how it helps}; keep only the ids
            "mitigations": [{"id": _s(mid, 20), "name": _s(m.get("name"), 160),
                             "techniques": sorted(_s(t, 20) for t in (m.get("techniques") or {}))}
                            for mid, m in sorted((atlas.get("mitigations") or {}).items()) if isinstance(m, dict)],
        },
        "tools": [{"name": _s(t.get("name"), 80), "url": _s(t.get("url"), 300), "what": _s(t.get("what"), 160),
                   "controls": [_s(x, 12) for x in t.get("controls") or []]} for t in tools.get("tools") or []],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="report changes, write nothing")
    a = ap.parse_args()
    data, hashes = {}, {}
    for n in FILES:
        data[n], hashes[n] = fetch(n)
    cat = trim(data["controls"], data["atlas"], data["tools"])
    cat["inputs_sha256"] = hashes
    if not cat["controls"]:
        raise SystemExit("no controls in controls.json; the site's format may have changed; nothing written")
    old = json.loads(OUT.read_text()) if OUT.exists() else {}
    same = old.get("inputs_sha256") == hashes
    print(f"controls {len(cat['controls'])}, ATLAS techniques {len(cat['atlas']['techniques'])}, "
          f"tools {len(cat['tools'])}, version {cat['version']} (ATLAS {cat['atlas_version']})")
    print("unchanged since last sync" if same else f"changed (previous version {old.get('version', 'none')})")
    if a.check:
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_suffix(".tmp")
    tmp.write_text(json.dumps(cat, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
    tmp.replace(OUT)
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
