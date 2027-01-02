"""Persistence mechanisms: things that make code survive a reboot or a logout.

Each item is emitted as a Finding. Severity is low by default; it is raised when the item
points at a user-writable / temp location, an unsigned or hidden binary, or a known abuse pattern.
Baseline diffing (new_since_baseline) is what makes this collector useful day to day.
"""
from __future__ import annotations

import os
import plistlib
import re
from pathlib import Path

from ..model import Finding, SuggestedAction
from ..util import IS_LINUX, IS_MAC, IS_WIN, home_dirs, read_text, run, sha256_file

SUSPICIOUS_PATH = re.compile(
    r"(/tmp/|/var/tmp/|/dev/shm/|/private/tmp/|/Users/Shared/|\\Temp\\|\\AppData\\Local\\Temp\\|"
    r"\\Users\\Public\\|/\.[^/]+/[^/]*$|\\ProgramData\\[^\\]+\.exe)", re.I)
SUSPICIOUS_CMD = re.compile(
    r"(curl|wget|Invoke-WebRequest|iwr |DownloadString|FromBase64String|base64 -d|"
    r"-enc(odedcommand)? |bash -i|/dev/tcp/|nc -e|ncat |socat |python[0-9.]* -c|osascript -e|"
    r"mshta|rundll32 .*javascript|regsvr32 /s /n /u /i:http)", re.I)


def _score(target: str, cmdline: str) -> tuple[str, str, list[str]]:
    reasons = []
    if SUSPICIOUS_PATH.search(target or "") or SUSPICIOUS_PATH.search(cmdline or ""):
        reasons.append("runs from temp/shared/hidden location")
    if SUSPICIOUS_CMD.search(cmdline or ""):
        reasons.append("command line contains download/exec/reverse-shell pattern")
    if target and not Path(target).exists() and not IS_WIN:
        reasons.append("target binary missing")
    if len(reasons) >= 2:
        return "high", "likely", reasons
    if reasons:
        return "medium", "heuristic", reasons
    return "low", "heuristic", reasons


def _emit(kind: str, key: str, target: str, cmdline: str, source: str,
          hint: str, mitre: list[str], extra: dict | None = None) -> Finding:
    sev, conf, reasons = _score(target, cmdline)
    ev = {"mechanism": kind, "source": source, "target": target, "cmdline": cmdline,
          "reasons": reasons}
    if target and Path(target).is_file():
        ev["target_sha256"] = sha256_file(Path(target))
    if extra:
        ev.update(extra)
    # "python3" or "bash" alone doesn't say which program this is: several services share it
    name, which = Path(target).name if target else key, (extra or {}).get("label") or (extra or {}).get("unit")
    return Finding(category="persistence", key=key,
                   title=f"{kind}: {name}" + (f" ({which})" if target and which else ""),
                   severity=sev, confidence=conf, evidence=ev, mitre=mitre,
                   action=SuggestedAction("disable_persistence", target=source,
                                          platform_hint=hint, extra={"key": key}))


# ---------------------------------------------------------------- macOS
def _mac() -> list[Finding]:
    out: list[Finding] = []
    dirs = [Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
    dirs += [h / "Library/LaunchAgents" for h in home_dirs()]
    for d in dirs:
        if not d.is_dir():
            continue
        for plist in d.glob("*.plist"):
            try:
                with open(plist, "rb") as f:
                    pl = plistlib.load(f)
            except Exception:
                out.append(Finding("persistence", str(plist), f"Unreadable launchd plist {plist.name}",
                                   "medium", "heuristic", {"source": str(plist)},
                                   mitre=["T1543.001"]))
                continue
            args = pl.get("ProgramArguments") or []
            target = pl.get("Program") or (args[0] if args else "")
            cmd = " ".join(map(str, args)) or target
            label = pl.get("Label", plist.stem)
            f = _emit("launchd", f"launchd:{label}", target, cmd, str(plist), "launchd",
                      ["T1543.001" if "Agents" in str(d) else "T1543.004"],
                      {"label": label, "run_at_load": pl.get("RunAtLoad"),
                       "keep_alive": bool(pl.get("KeepAlive"))})
            out.append(f)
    # Login items (Background Task Management). sfltool needs root; output is best-effort.
    # Not run without root: macOS then pops an administrator password dialog at the person using the Mac,
    # which a background scan must never do (seen when running scans and tests as a normal user).
    btm = run(["sfltool", "dumpbtm"], timeout=20) if os.geteuid() == 0 else ""
    for m in re.finditer(r"URL:\s+(file://\S+)", btm):
        path = m.group(1).replace("file://", "")
        out.append(_emit("login_item", f"btm:{path}", path, path, "sfltool dumpbtm",
                         "btm", ["T1547.015"]))
    # cron + periodic + shell rc
    out += _cron_and_rc()
    # emond (deprecated but still abused on older macOS)
    emond = Path("/etc/emond.d/rules")
    if emond.is_dir() and any(emond.iterdir()):
        out.append(Finding("persistence", "emond", "emond rules present", "high", "likely",
                           {"path": str(emond)}, mitre=["T1546.014"]))
    return out


# ---------------------------------------------------------------- Linux
def _linux() -> list[Finding]:
    out: list[Finding] = []
    unit_dirs = [Path("/etc/systemd/system"), Path("/usr/local/lib/systemd/system")]
    unit_dirs += [h / ".config/systemd/user" for h in home_dirs()]
    for d in unit_dirs:
        if not d.is_dir():
            continue
        for unit in list(d.glob("*.service")) + list(d.glob("*.timer")) + list(d.glob("*/*.service")):
            if unit.is_symlink() and str(os.readlink(unit)).startswith("/dev/null"):
                continue  # masked
            text = read_text(unit.resolve() if unit.is_symlink() else unit)
            m = re.search(r"^ExecStart=\s*[-@:+!]*(\S+)(.*)$", text, re.M)
            target = m.group(1) if m else ""
            cmd = (m.group(1) + m.group(2)) if m else ""
            out.append(_emit("systemd", f"systemd:{unit.name}:{d}", target, cmd,
                             str(unit), "systemd", ["T1543.002"], {"unit": unit.name}))
    # LD_PRELOAD system-wide: a classic userland rootkit / keylogger hook
    pre = Path("/etc/ld.so.preload")
    if pre.exists() and read_text(pre).strip():
        out.append(Finding("persistence", "ld.so.preload", "/etc/ld.so.preload is populated",
                           "high", "likely", {"content": read_text(pre)[:2000]},
                           mitre=["T1574.006"],
                           action=SuggestedAction("quarantine_file", str(pre),
                                                  expect_sha256=sha256_file(pre))))
    # SSH authorized_keys: persistence via key
    for h in home_dirs() + [Path("/root")]:
        ak = h / ".ssh/authorized_keys"
        if ak.exists():
            keys = [l for l in read_text(ak).splitlines() if l.strip() and not l.startswith("#")]
            for k in keys:
                parts = k.split()
                comment = parts[-1] if len(parts) >= 3 else ""
                forced = "command=" in k
                out.append(Finding("persistence", f"ssh_key:{ak}:{(parts[1] if len(parts) > 1 else k)[-24:]}",
                                   f"SSH authorized key for {h.name} ({comment or 'no comment'})",
                                   "medium" if forced else "low", "heuristic",
                                   {"file": str(ak), "comment": comment, "forced_command": forced,
                                    "key_tail": (parts[1] if len(parts) > 1 else "")[-24:]},
                                   mitre=["T1098.004"]))
    # rc.local, profile.d, udev rules that RUN programs
    rc = Path("/etc/rc.local")
    if rc.exists():
        body = "\n".join(l for l in read_text(rc).splitlines() if l.strip() and not l.startswith("#") and l.strip() != "exit 0")
        if body:
            out.append(_emit("rc.local", "rc.local", "", body, str(rc), "file", ["T1037.004"]))
    for rule in Path("/etc/udev/rules.d").glob("*.rules") if Path("/etc/udev/rules.d").is_dir() else []:
        for line in read_text(rule).splitlines():
            m = re.search(r'RUN\+?="([^"]+)"', line)
            if m:
                out.append(_emit("udev", f"udev:{rule.name}:{m.group(1)}", m.group(1).split()[0],
                                 m.group(1), str(rule), "file", ["T1546"]))
    out += _cron_and_rc()
    return out


def _cron_and_rc() -> list[Finding]:
    out: list[Finding] = []
    cron_files = [Path("/etc/crontab")]
    for d in ("/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs", "/usr/lib/cron/tabs",
              "/var/at/tabs"):
        p = Path(d)
        if p.is_dir():
            try:
                cron_files += [f for f in p.iterdir() if f.is_file()]
            except PermissionError:
                pass
    for cf in cron_files:
        for line in read_text(cf).splitlines():
            s = line.strip()
            if not s or s.startswith("#") or re.match(r"^[A-Z_]+=", s):
                continue
            out.append(_emit("cron", f"cron:{cf}:{s}", "", s, str(cf), "cron", ["T1053.003"]))
    # shell startup files: only report lines that match suspicious patterns (otherwise too noisy)
    rc_names = (".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin")
    for h in home_dirs():
        for n in rc_names:
            p = h / n
            if not p.exists():
                continue
            for i, line in enumerate(read_text(p).splitlines(), 1):
                if SUSPICIOUS_CMD.search(line) or "LD_PRELOAD" in line or "DYLD_INSERT_LIBRARIES" in line:
                    out.append(Finding("persistence", f"rc:{p}:{line.strip()}",
                                       f"Suspicious line in {p.name}", "medium", "heuristic",
                                       {"file": str(p), "line_no": i, "line": line.strip()[:500]},
                                       mitre=["T1546.004"]))
    return out


# ---------------------------------------------------------------- Windows
def _win() -> list[Finding]:
    out: list[Finding] = []
    try:
        import winreg  # type: ignore
    except ImportError:
        return out
    run_keys = [
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    for hive, sub in run_keys:
        try:
            with winreg.OpenKey(hive, sub) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    hive_name = "HKLM" if hive == winreg.HKEY_LOCAL_MACHINE else "HKCU"
                    exe = _win_exe(str(val))
                    out.append(_emit("run_key", f"run:{hive_name}\\{sub}\\{name}", exe, str(val),
                                     f"{hive_name}\\{sub}", "run_key", ["T1547.001"],
                                     {"value_name": name}))
        except OSError:
            continue
    # Winlogon Shell / Userinit hijack
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon") as k:
            for vn, normal in (("Shell", "explorer.exe"), ("Userinit", r"c:\windows\system32\userinit.exe,")):
                try:
                    v, _ = winreg.QueryValueEx(k, vn)
                    if str(v).strip().lower() != normal:
                        out.append(Finding("persistence", f"winlogon:{vn}", f"Winlogon {vn} modified",
                                           "high", "likely", {"value": v, "expected": normal},
                                           mitre=["T1547.004"]))
                except OSError:
                    pass
    except OSError:
        pass
    # Startup folders
    for sf in [Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
               Path(os.environ.get("ProgramData", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\StartUp"]:
        if sf.is_dir():
            for f in sf.iterdir():
                if f.name.lower() == "desktop.ini":
                    continue
                out.append(_emit("startup_folder", f"startup:{f}", str(f), str(f), str(f), "file",
                                 ["T1547.001"]))
    # Scheduled tasks (CSV, verbose)
    csv_out = run(["schtasks", "/query", "/fo", "CSV", "/v"], timeout=60)
    import csv
    import io
    seen = set()
    for row in csv.DictReader(io.StringIO(csv_out)):
        name = row.get("TaskName", "")
        cmd = row.get("Task To Run", "")
        if not name or name in seen or name.startswith("\\Microsoft\\"):
            continue
        seen.add(name)
        out.append(_emit("scheduled_task", f"task:{name}", _win_exe(cmd), cmd, name,
                         "scheduled_task", ["T1053.005"], {"author": row.get("Author", "")}))
    # WMI event subscriptions: rare in legit use, common in fileless persistence
    wmi = run(["powershell", "-NoProfile", "-Command",
               "Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer "
               "| Select-Object Name,CommandLineTemplate | ConvertTo-Json"], timeout=60)
    if wmi.strip() and wmi.strip() not in ("", "null"):
        out.append(Finding("persistence", "wmi_consumers", "WMI CommandLineEventConsumer present",
                           "high", "likely", {"raw": wmi[:4000]}, mitre=["T1546.003"]))
    # Non-Microsoft services
    svc = run(["powershell", "-NoProfile", "-Command",
               "Get-CimInstance Win32_Service | Where-Object {$_.PathName -notmatch 'Windows\\\\System32|Windows\\\\SysWOW64'}"
               " | Select-Object Name,PathName,StartMode | ConvertTo-Json"], timeout=60)
    import json
    try:
        rows = json.loads(svc) if svc.strip() else []
        rows = rows if isinstance(rows, list) else [rows]
        for r in rows:
            if r.get("StartMode") == "Disabled":
                continue
            out.append(_emit("service", f"svc:{r.get('Name')}", _win_exe(r.get("PathName") or ""),
                             r.get("PathName") or "", r.get("Name") or "", "service", ["T1543.003"]))
    except json.JSONDecodeError:
        pass
    return out


def _win_exe(cmd: str) -> str:
    cmd = cmd.strip()
    if cmd.startswith('"'):
        return cmd[1:].split('"', 1)[0]
    m = re.match(r"(.+?\.(exe|dll|bat|cmd|ps1|vbs|js))", cmd, re.I)
    return m.group(1) if m else cmd.split(" ")[0]


def collect() -> list[Finding]:
    if IS_MAC:
        return _mac()
    if IS_LINUX:
        return _linux()
    if IS_WIN:
        return _win()
    return []
