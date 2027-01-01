#!/usr/bin/env python3
"""Refresh the bundled STIG/SCAP content in rules/stig/ by hand. Nothing is fetched at runtime.

  python3 tools/sync_stig.py --mscp DIR --ssg DIR

  --mscp   an unpacked release of github.com/usnistgov/macos_security (branch or tag for the macOS version)
  --ssg    a folder holding ssg-opensuse16-ds.xml and LICENSE from a github.com/ComplianceAsCode/content release zip

Writes macos27.json and opensuse16.json (rules, plain-language text, the exact check/fix scripts) and a compressed copy
of the openSUSE SCAP data stream, which `oscap` evaluates. Needs PyYAML. Licences: rules/stig/NOTICE.md.
"""
import argparse
import hashlib
import json
import lzma
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

OUT = Path(__file__).resolve().parent.parent / "rules" / "stig"
X = "{http://checklists.nist.gov/xccdf/1.2}"
RULE = "xccdf_org.ssgproject.content_rule_"
PROFILE = "xccdf_org.ssgproject.content_profile_stig"


def clean(s, n=900):
    s = re.sub(r"[ \t]+", " ", str(s or "")).strip()
    s = re.sub(r"\s*\n\s*", "\n", s)
    return s if len(s) <= n else s[:n].rsplit(" ", 1)[0] + " …"


def macos(root: Path) -> dict:
    data = root / "src/mscp/data"
    base = yaml.safe_load((data / "baselines/macos/disa_stig_macos_27.0.yaml").read_text())
    files = {p.stem: p for p in (data / "rules").rglob("*.yaml")}
    out = {}
    for sec in base["profile"]:
        for rid in sec["rules"]:
            if sec["section"].lower().startswith("supplemental"):
                continue
            d = yaml.safe_load(files[rid].read_text())
            plat = d["platforms"]["macOS"]
            ver = plat.get("27.0") or {}
            enf = ver.get("enforcement_info") or plat.get("enforcement_info") or {}
            sev = next((b.get("severity") for b in ver.get("benchmarks") or [] if b["name"] == "disa_stig"), None)
            stig = ((d.get("references") or {}).get("disa") or {}).get("disa_stig") or {}
            odv = (d.get("odv") or {}).get("disa_stig", (d.get("odv") or {}).get("recommended"))
            sub = lambda v: v.replace("$ODV", str(odv)) if isinstance(v, str) and odv is not None else v  # noqa: E731
            text = str(d.get("discussion") or "")
            if (ver.get("enforcement_info") or {}).get("check") is None and "check" not in enf:
                enf = {}
            if "Vendor Description" in text or "Copyright" in text:
                raise SystemExit(f"{rid}: vendor-copyrighted text, can't be redistributed")
            chk = enf.get("check") or {}
            res = chk.get("result") or {}
            kind = next(iter(res), None)
            out[rid] = {"title": sub(d["title"]), "severity": sev or "medium", "ref": (stig.get("macos_27") or stig.get("macos_277") or [""])[0],   # 277: typo upstream
                       
                        "section": sec["section"], "why": clean(sub(text)), "check": sub(chk.get("shell")),
                        "expect": None if kind is None else str(sub(res[kind])).lower() if kind == "boolean" else str(sub(res[kind])),
                        "fix": sub((enf.get("fix") or {}).get("shell")), "profile": bool(d.get("mobileconfig_info"))}
    return out


def opensuse(ds: Path) -> dict:
    b = next(ET.parse(ds).iter(X + "Benchmark"))
    prof = next(p for p in b.iter(X + "Profile") if p.get("id") == PROFILE)
    sel = {s.get("idref") for s in prof.findall(X + "select") if s.get("selected") == "true"}
    refine = {r.get("idref"): r.get("selector") for r in prof.findall(X + "refine-value")}
    setv = {r.get("idref"): r.text or "" for r in prof.findall(X + "set-value")}
    values = {}
    for v in b.iter(X + "Value"):
        vals = {x.get("selector"): x.text or "" for x in v.findall(X + "value")}
        values[v.get("id")] = setv.get(v.get("id"), vals.get(refine.get(v.get("id")), vals.get(None, "")))

    def flat(e) -> str:
        if e is None:
            return ""
        s = e.text or ""
        for c in e:
            s += values.get(c.get("idref"), "") if c.tag == X + "sub" else flat(c)
            s += c.tail or ""
        return s

    out = {}
    for r in b.iter(X + "Rule"):
        if r.get("id") not in sel:
            continue
        fix = next((f for f in r.findall(X + "fix") if f.get("system") == "urn:xccdf:fix:script:sh"), None)
        out[r.get("id")[len(RULE):]] = {
            "title": clean(flat(r.find(X + "title"))), "severity": r.get("severity") or "unknown", "ref": "",
            "section": "", "why": clean(flat(r.find(X + "rationale"))), "what": clean(flat(r.find(X + "description"))),
            "fix": flat(fix).strip() or None, "profile": False}
    return out


def drop_dangling(raw: bytes) -> bytes:
    """Remove requires/conflicts that name a rule the file doesn't contain: `oscap` aborts the whole scan on those
    (0.1.83: sshd_enable_warning_banner conflicts with a rule that isn't there)."""
    ids = set(re.findall(rb'<xccdf-1\.2:(?:Rule|Group|Value)\b[^>]*?\bid="([^"]+)"', raw))

    def keep(m):
        gone = [i for i in m.group(1).split() if i not in ids]
        if gone:
            print("removed a reference to a missing rule:", b", ".join(gone).decode())
        return b"" if gone else m.group(0)
    return re.sub(rb'[ \t]*<xccdf-1\.2:(?:requires|conflicts) idref="([^"]+)"/>\n', keep, raw)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mscp", required=True, type=Path)
    ap.add_argument("--ssg", required=True, type=Path)
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    raw = drop_dangling((a.ssg / "ssg-opensuse16-ds.xml").read_bytes())
    mac, suse = macos(a.mscp), opensuse(a.ssg / "ssg-opensuse16-ds.xml")
    (OUT / "ssg-opensuse16-ds.xml.xz").write_bytes(lzma.compress(raw, preset=9 | lzma.PRESET_EXTREME))
    for name, body in (("macos27.json", {"rules": mac}),
                       ("opensuse16.json", {"datastream": "ssg-opensuse16-ds.xml.xz", "sha256": hashlib.sha256(raw).hexdigest(),
                                            "profile_id": PROFILE, "rules": suse})):
        (OUT / name).write_text(json.dumps(body, indent=1, ensure_ascii=False, sort_keys=True) + "\n")
        print(name, len(body["rules"]), "rules,", sum(bool(r["fix"]) for r in body["rules"].values()), "with a fix script")


if __name__ == "__main__":
    sys.exit(main())
