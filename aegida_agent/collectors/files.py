"""Suspicious files in the places malware actually lands.

Checks (cheap -> expensive):
  - native executables / scripts in temp, Downloads, shared, hidden dirs
  - disguised extensions (invoice.pdf.app, report.docx.sh, magic bytes vs extension mismatch)
  - packed/encrypted payloads (high entropy executables)
  - macOS: quarantine-flag stripped from downloaded executables, unsigned/ad-hoc Mach-O
  - Linux: SUID/SGID binaries outside package-managed paths, executables in /dev/shm
  - known-bad SHA-256 list (rules/bad_hashes.txt) and YARA rules (rules/*.yar) if yara-python is installed
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from ..model import Finding, SuggestedAction
from ..util import (IS_LINUX, IS_MAC, home_dirs, is_executable_bytes, read_head, run,
                    sha256_file, shannon_entropy, walk_files)

RULES_DIR = Path(__file__).resolve().parent.parent.parent / "rules"
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".mp4", ".zip"}
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp[34])\.(app|command|sh|py|exe|scr|js|pkg|dmg)$", re.I)


def _hot_dirs() -> list[Path]:
    d = [Path("/tmp"), Path("/var/tmp")]
    if IS_LINUX:
        d += [Path("/dev/shm"), Path("/run/shm")]
    if IS_MAC:
        d += [Path("/private/tmp"), Path("/Users/Shared")]
        tmpdir = os.environ.get("TMPDIR")
        if tmpdir:
            d.append(Path(tmpdir))
    for h in home_dirs():
        d += [h / "Downloads", h / "Desktop", h / ".local/bin", h / ".cache",
              h / "Library/Application Support"]
    seen, out = set(), []
    for p in d:
        r = p.resolve() if p.exists() else p
        if r not in seen:
            seen.add(r)
            out.append(p)
    return out


def _load_bad_hashes() -> set[str]:
    f = RULES_DIR / "bad_hashes.txt"
    if not f.exists():
        return set()
    return {l.split()[0].lower() for l in f.read_text().splitlines()
            if l.strip() and not l.startswith("#") and len(l.split()[0]) == 64}


def _load_yara():
    try:
        import yara  # type: ignore
    except ImportError:
        return None
    rules = {str(p): str(p) for p in RULES_DIR.glob("*.yar")}
    if not rules:
        return None
    try:
        return yara.compile(filepaths=rules)
    except Exception:
        return None


def _mac_signing(path: Path) -> str:
    """'apple' | 'developer_id' | 'adhoc' | 'unsigned' | 'invalid'"""
    import subprocess  # codesign writes its details to stderr, so run() isn't enough
    try:
        r = subprocess.run(["codesign", "-dv", "--verbose=2", str(path)],
                           capture_output=True, text=True, timeout=10)
        info = r.stderr + r.stdout
    except Exception:
        return "unknown"
    if "not signed" in info:
        return "unsigned"
    if "Signature=adhoc" in info:
        return "adhoc"
    if "Authority=Software Signing" in info or "Authority=Apple" in info:
        return "apple"
    if "Developer ID" in info or "Apple Mac OS Application Signing" in info:
        return "developer_id"
    return "invalid" if r.returncode else "unknown"


def _mac_has_quarantine(path: Path) -> bool:
    return "com.apple.quarantine" in run(["xattr", str(path)], timeout=5)


def collect(deep: bool = False) -> list[Finding]:
    out: list[Finding] = []
    bad = _load_bad_hashes()
    yr = _load_yara()
    max_depth = 6 if deep else 3
    for path in walk_files(_hot_dirs(), max_depth=max_depth, max_files=50000 if deep else 15000):
        try:
            st = path.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
            continue
        head = read_head(path, 4096)
        kind = is_executable_bytes(head)
        name = path.name
        reasons, sev, conf = [], "info", "heuristic"
        mitre: list[str] = []

        if DOUBLE_EXT.search(name):
            reasons.append("double extension disguising an executable")
            sev, mitre = "high", ["T1036.007"]
        if kind and path.suffix.lower() in DOC_EXT:
            reasons.append(f"{kind} executable disguised with {path.suffix} extension")
            sev, mitre = "high", ["T1036.008"]
        if kind in ("elf", "macho", "pe"):
            in_temp = any(s in str(path) for s in ("/tmp/", "/dev/shm/", "/var/tmp/", "/Users/Shared/", "/T/"))
            if in_temp:
                reasons.append(f"native {kind} binary in temp/shared location")
                sev = max(sev, "medium", key=["info", "low", "medium", "high"].index)
            if name.startswith(".") and kind:
                reasons.append("hidden executable")
                sev = "medium" if sev in ("info", "low") else sev
            if st.st_size < 32 * 1024 * 1024:
                ent = shannon_entropy(read_head(path, 262144))
                if ent > 7.6:
                    reasons.append(f"very high entropy ({ent:.2f}) - packed or encrypted")
                    sev = "medium" if sev in ("info", "low") else sev
        if IS_LINUX and (st.st_mode & (stat.S_ISUID | stat.S_ISGID)) and kind:
            reasons.append("SUID/SGID binary outside system paths")
            sev, conf, mitre = "high", "likely", ["T1548.001"]
        if IS_MAC and kind == "macho" and "/Downloads/" in str(path):
            signing = _mac_signing(path)
            if signing in ("unsigned", "adhoc", "invalid"):
                reasons.append(f"Mach-O in Downloads is {signing}")
                sev = "medium" if sev in ("info", "low") else sev
            if not _mac_has_quarantine(path):
                reasons.append("quarantine attribute stripped (Gatekeeper bypass pattern)")
                sev, mitre = "high", mitre + ["T1553.001"]

        digest = None
        if reasons or bad or yr:
            digest = sha256_file(path) if (reasons or bad) else None
        if digest and digest in bad:
            reasons.append("SHA-256 matches known-bad list")
            sev, conf = "critical", "confirmed"
        if yr and (kind or reasons):
            try:
                matches = yr.match(str(path), timeout=10)
                if matches:
                    reasons.append("YARA: " + ", ".join(m.rule for m in matches))
                    sev, conf = "high", "likely"
            except Exception:
                pass

        if not reasons:
            continue
        if len(reasons) >= 2 and conf == "heuristic":
            conf = "likely"
        digest = digest or sha256_file(path)
        out.append(Finding("file", str(path), f"Suspicious file: {name}", sev, conf,
                           {"path": str(path), "size": st.st_size, "type": kind,
                            "sha256": digest, "reasons": reasons, "mtime": st.st_mtime},
                           mitre=mitre or ["T1204.002"],
                           action=SuggestedAction("quarantine_file", str(path), expect_sha256=digest)))
    return out
