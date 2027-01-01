"""Keylogger indicators.

There's no universal "is this a keylogger" check. What we can see is *who has the access a
keylogger needs*:
  macOS  - TCC grants for Input Monitoring / Accessibility / Post Event / Screen Recording
  Linux  - processes holding /dev/input/event* or /dev/uinput open, LD_PRELOAD in process env,
           `xinput test` style X11 sniffers
  Windows- unsigned processes running from user-writable paths (hooks via SetWindowsHookEx
           need native ETW/driver telemetry to see directly) [VERIFY-level]
  all    - process names/cmdlines matching known keylogger tools
"""
from __future__ import annotations

import os
import re
import sqlite3
from pathlib import Path

import psutil

from ..model import Finding, SuggestedAction
from ..util import IS_LINUX, IS_MAC, IS_WIN, home_dirs, run

KNOWN_KEYLOGGERS = re.compile(
    r"\b(logkeys|lkl|uberkey|pykeylogger|keysniffer|xkeysnail|xspy|keylogger|klogger|"
    r"revealer|refog|spyrix|ardamax|kidlogger|elite.?keylogger|actual.?keylogger|"
    r"pynput.*keyboard|keyboard\.on_press|showkey|evtest)\b", re.I)

# Things that legitimately read raw input on Linux desktops
LINUX_INPUT_ALLOW = {"Xorg", "Xwayland", "gnome-shell", "kwin_wayland", "kwin_x11", "sway",
                     "weston", "mutter", "systemd-logind", "libinput", "upowerd", "acpid",
                     "gsd-media-keys", "gsd-power", "hyprland", "Hyprland", "wayfire",
                     "thermald", "triggerhappy", "thd", "gpm", "kded5", "kded6", "plasmashell",
                     "ibus-daemon", "fcitx5", "input-remapper-service", "keyd", "kmonad",
                     "brltty", "iio-sensor-proxy", "cosmic-comp", "labwc", "niri"}

# macOS bundle ids commonly granted input/accessibility (user should extend via config)
MAC_TCC_SERVICES = {
    "kTCCServiceListenEvent": ("Input Monitoring", "high"),
    "kTCCServicePostEvent": ("Post keyboard/mouse events", "medium"),
    "kTCCServiceAccessibility": ("Accessibility (can read UI + keystrokes)", "medium"),
    "kTCCServiceScreenCapture": ("Screen Recording", "medium"),
}


def _known_names() -> list[Finding]:
    out = []
    me = os.getpid()
    for p in psutil.process_iter(["pid", "name", "cmdline", "exe", "username"]):
        if p.info["pid"] == me:
            continue
        cmd = " ".join(p.info.get("cmdline") or [])
        hay = f"{p.info.get('name') or ''} {cmd}"
        if KNOWN_KEYLOGGERS.search(hay) or re.search(r"\bxinput\s+(test|test-xi2)\b", cmd):
            out.append(Finding("keylogger", f"proc:{p.info.get('exe') or p.info.get('name')}",
                               f"Process matches known keylogger tooling: {p.info.get('name')}",
                               "high", "likely",
                               {"pid": p.info["pid"], "name": p.info.get("name"), "cmdline": cmd[:1000],
                                "exe": p.info.get("exe"), "user": p.info.get("username")},
                               mitre=["T1056.001"],
                               action=SuggestedAction("kill_process", str(p.info["pid"]),
                                                      expect_name=p.info.get("name"))))
    return out


def _linux() -> list[Finding]:
    out = []
    for p in psutil.process_iter(["pid", "name", "exe", "username", "cmdline"]):
        name = p.info.get("name") or ""
        # raw input device readers
        try:
            fds = os.listdir(f"/proc/{p.pid}/fd")
        except (PermissionError, FileNotFoundError):
            fds = []
        devs = set()
        for fd in fds:
            try:
                tgt = os.readlink(f"/proc/{p.pid}/fd/{fd}")
            except OSError:
                continue
            if tgt.startswith("/dev/input/event") or tgt == "/dev/uinput":
                devs.add(tgt)
        if devs and name not in LINUX_INPUT_ALLOW:
            out.append(Finding("keylogger", f"input_reader:{p.info.get('exe') or name}",
                               f"{name} has raw input devices open",
                               "high", "likely",
                               {"pid": p.pid, "name": name, "exe": p.info.get("exe"),
                                "user": p.info.get("username"), "devices": sorted(devs),
                                "cmdline": " ".join(p.info.get("cmdline") or [])[:500]},
                               mitre=["T1056.001"],
                               action=SuggestedAction("kill_process", str(p.pid), expect_name=name)))
        # LD_PRELOAD injected into a running process
        try:
            env = open(f"/proc/{p.pid}/environ", "rb").read().split(b"\0")
        except (PermissionError, FileNotFoundError, ProcessLookupError):
            env = []
        for e in env:
            if e.startswith(b"LD_PRELOAD="):
                val = e.split(b"=", 1)[1].decode(errors="replace")
                if val and "libgtk3-nocsd" not in val and "vglfaker" not in val:
                    out.append(Finding("keylogger", f"ld_preload:{name}:{val}",
                                       f"{name} runs with LD_PRELOAD={val}",
                                       "medium", "heuristic",
                                       {"pid": p.pid, "name": name, "preload": val},
                                       mitre=["T1574.006"]))
    if Path("/dev/uinput").exists():
        try:
            mode = Path("/dev/uinput").stat().st_mode & 0o777
            if mode & 0o006:
                out.append(Finding("keylogger", "uinput_perms", "/dev/uinput is world-accessible",
                                   "medium", "likely", {"mode": oct(mode)}, mitre=["T1056.001"]))
        except OSError:
            pass
    return out


def _mac() -> list[Finding]:
    out = []
    dbs = [Path("/Library/Application Support/com.apple.TCC/TCC.db")]
    dbs += [h / "Library/Application Support/com.apple.TCC/TCC.db" for h in home_dirs()]
    readable = False
    for db in dbs:
        if not db.exists():
            continue
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            # sql-safe: only "?" placeholders are inserted; the service names are bound as values
            rows = con.execute(
                "SELECT service, client, client_type, auth_value, last_modified FROM access "
                f"WHERE service IN ({','.join('?' * len(MAC_TCC_SERVICES))})",
                tuple(MAC_TCC_SERVICES)).fetchall()
            con.close()
            readable = True
        except sqlite3.Error:
            continue
        for service, client, ctype, auth, modified in rows:
            if auth != 2:   # 2 == allowed
                continue
            label, sev = MAC_TCC_SERVICES[service]
            apple = str(client).startswith("com.apple.")
            path_client = ctype == 1
            odd_path = path_client and not str(client).startswith(("/Applications/", "/System/", "/usr/"))
            if apple:
                sev = "info"
            elif odd_path:
                sev = "high"
            out.append(Finding("keylogger", f"tcc:{service}:{client}",
                               f"{client} has {label}",
                               sev, "likely" if odd_path else "heuristic",
                               {"service": service, "client": client,
                                "client_is_path": path_client, "db": str(db),
                                "last_modified": modified},
                               mitre=["T1056.001"]))
    if not readable:
        out.append(Finding("keylogger", "tcc_unreadable",
                           "TCC database unreadable: grant the agent Full Disk Access to audit "
                           "Input Monitoring / Accessibility grants",
                           "info", "confirmed", {}))
    # Secure Keyboard Entry holders (who is blocking other apps from reading keys)
    ioreg = run(["ioreg", "-l", "-w", "0"], timeout=20)
    m = re.search(r'"kCGSSessionSecureInputPID"=(\d+)', ioreg)
    if m:
        pid = int(m.group(1))
        try:
            name = psutil.Process(pid).name()
        except psutil.Error:
            name = "?"
        out.append(Finding("keylogger", "secure_input_holder", f"Secure input held by {name}",
                           "info", "confirmed", {"pid": pid, "name": name}))
    return out


def _win() -> list[Finding]:
    out = []
    risky = re.compile(r"\\(AppData\\(Local|Roaming)|Temp|Users\\Public|ProgramData)\\", re.I)
    cands = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        exe = p.info.get("exe") or ""
        if exe and risky.search(exe):
            cands.append((p.info["pid"], p.info.get("name"), exe))
    if not cands:
        return out
    # Batch signature check through PowerShell (one call)
    paths = sorted({c[2] for c in cands})[:200]
    ps = ("$ErrorActionPreference='SilentlyContinue';" +
          ";".join(f"$s=Get-AuthenticodeSignature -LiteralPath '{p.replace(chr(39), chr(39)*2)}';"
                   f"Write-Output ('{{0}}|{{1}}' -f $s.Status,'{p.replace(chr(39), chr(39)*2)}')" for p in paths))
    sig = {}
    for line in run(["powershell", "-NoProfile", "-Command", ps], timeout=120).splitlines():
        if "|" in line:
            st, path = line.split("|", 1)
            sig[path.strip()] = st.strip()
    for pid, name, exe in cands:
        status = sig.get(exe, "Unknown")
        if status != "Valid":
            out.append(Finding("keylogger", f"unsigned_userpath:{exe}",
                               f"Unsigned process running from user-writable path: {name}",
                               "medium", "heuristic",
                               {"pid": pid, "name": name, "exe": exe, "signature": status,
                                "note": "Windows keyboard hooks need ETW/Sysmon to observe directly; "
                                        "this is an access-pattern indicator [VERIFY]"},
                               mitre=["T1056.001"],
                               action=SuggestedAction("kill_process", str(pid), expect_name=name)))
    return out


def collect() -> list[Finding]:
    out = _known_names()
    if IS_LINUX:
        out += _linux()
    elif IS_MAC:
        out += _mac()
    elif IS_WIN:
        out += _win()
    return out
