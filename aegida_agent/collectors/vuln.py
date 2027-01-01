"""Vulnerabilities and misconfigurations.

Fixable items come straight from the fix catalog (fixes.plans()), so the finding you
approve carries the exact plan the agent will re-check and apply.

Report-only items (no safe automatic fix):
  macOS : SIP disabled, FileVault off, Homebrew packages with updates
  Linux : no firewall installed at all, reboot pending after updates
  both  : Flask/Werkzeug debugger reachable (remote code execution), Flask dev server exposed
"""
from __future__ import annotations

import json
import os
import pwd
import re
import socket
from pathlib import Path

import psutil

from .. import fixes
from ..model import Finding, SuggestedAction
from ..util import IS_LINUX, IS_MAC, run


def _fix_findings() -> list[Finding]:
    out = []
    for fid, plan in fixes.plans().items():
        fx = fixes.FIXES[fid]
        out.append(Finding(
            "vuln", f"fix:{fid}", fx.title, fx.severity, "confirmed",
            {"fix_id": fid, "fix_plan": plan, "reversible": fx.reversible, "risk": fx.risk},
            mitre=list(fx.mitre),
            action=SuggestedAction("apply_fix", target=fid, extra={"params": plan["params"],
                                                                  "reversible": fx.reversible,
                                                                  "risk": fx.risk,
                                                                  **({"confirm_word": plan["confirm_word"]}
                                                                     if plan.get("confirm_word") else {})})))
    return out


# ------------------------------------------------------------------ report-only
def _mac_report_only() -> list[Finding]:
    out = []
    sip = run(["csrutil", "status"], timeout=10)
    if "disabled" in sip.lower():
        out.append(Finding("vuln", "mac_sip_off", "System Integrity Protection is disabled", "critical", "confirmed",
                           {"output": sip.strip(),
                            "fix": "Boot to Recovery (hold power on Apple silicon), open Terminal, run "
                                   "`csrutil enable`, restart. Can't be changed from a running system."},
                           mitre=["T1562.001"]))
    fv = run(["fdesetup", "status"], timeout=10)
    if "FileVault is Off" in fv:
        out.append(Finding("vuln", "mac_filevault_off", "FileVault disk encryption is off", "high", "confirmed",
                           {"output": fv.strip(),
                            "fix": "System Settings > Privacy & Security > FileVault > Turn On. Store the "
                                   "recovery key somewhere safe. Left manual on purpose: it needs your "
                                   "password and a recovery-key decision."},
                           mitre=["T1005"]))
    # Homebrew refuses to run as root; ask it as the user who owns the prefix
    for prefix in ("/opt/homebrew", "/usr/local/Homebrew"):
        brew = Path(prefix) / "bin/brew" if prefix == "/opt/homebrew" else Path("/usr/local/bin/brew")
        if not brew.exists():
            continue
        try:
            owner = pwd.getpwuid(Path(prefix).stat().st_uid).pw_name
        except (KeyError, OSError):
            continue
        cmd = [str(brew), "outdated", "--json=v2"]
        if os.geteuid() == 0 and owner != "root":
            cmd = ["sudo", "-u", owner, "-H", "env", "HOMEBREW_NO_AUTO_UPDATE=1"] + cmd
        raw = run(cmd, timeout=90)
        try:
            data = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            continue
        pkgs = [f"{f['name']} {(f.get('installed_versions') or ['?'])[-1]} -> {f.get('current_version')}"
                for f in data.get("formulae", [])] + \
               [f"{c['name']} -> {c.get('current_version')} (cask)" for c in data.get("casks", [])]
        if pkgs:
            out.append(Finding("vuln", "brew_outdated", f"{len(pkgs)} Homebrew package(s) have updates",
                               "medium" if len(pkgs) > 10 else "low", "confirmed",
                               {"packages": pkgs[:60],
                                "fix": f"As {owner} (not sudo): brew update && brew upgrade"}))
        break
    return out


def _linux_report_only() -> list[Finding]:
    out = []
    fw = fixes.FIXES["linux_firewall_on"]
    if not fw.active() and not fw._backend():
        out.append(Finding("vuln", "no_firewall_installed", "No host firewall is installed", "high", "confirmed",
                           {"fix": "openSUSE: zypper in firewalld | RHEL: dnf install firewalld | "
                                   "Debian/Ubuntu: apt install ufw - then re-scan to get the one-click fix"}))
    reboot = None
    if Path("/var/run/reboot-required").exists():
        reboot = "Debian/Ubuntu reboot-required flag is set"
    elif fixes.which("zypper"):
        r = run(["zypper", "needs-rebooting"], timeout=60)
        if "reboot" in r.lower() and "no core libraries" not in r.lower():
            reboot = r.strip()[:300]
    elif fixes.which("needs-restarting"):
        r = run(["needs-restarting", "-r"], timeout=60)
        if "Reboot is required" in r:
            reboot = r.strip()[:300]
    if reboot:
        out.append(Finding("vuln", "reboot_pending", "Reboot needed to finish security updates", "medium",
                           "confirmed", {"detail": reboot,
                                         "fix": "Reboot when convenient (sudo systemctl reboot). The running "
                                                "kernel/libraries stay vulnerable until then."}))
    return out


def _http_get(host: str, port: int, path: str) -> str:
    try:
        with socket.create_connection((host, port), timeout=1.5) as s:
            s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}:{port}\r\nUser-Agent: aegida-selfcheck\r\n\r\n".encode())
            data = b""
            while len(data) < 65536:
                chunk = s.recv(8192)
                if not chunk:
                    break
                data += chunk
            return data.decode(errors="replace")
    except OSError:
        return ""


def _flask_checks() -> list[Finding]:
    out = []
    try:
        from .exposure import public_local_ports
        funneled = public_local_ports()
    except Exception:
        funneled = set()
    try:
        conns = psutil.net_connections(kind="tcp")
    except psutil.AccessDenied:
        return out
    seen = set()
    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.laddr or not c.pid:
            continue
        try:
            pname = psutil.Process(c.pid).name().lower()
        except psutil.Error:
            continue
        if "python" not in pname and "flask" not in pname:
            continue
        ip = c.laddr.ip
        port = c.laddr.port
        if (ip, port) in seen:
            continue
        seen.add((ip, port))
        probe_host = "127.0.0.1" if ip in ("0.0.0.0", "::", "127.0.0.1") else ip
        via_funnel = port in funneled
        exposed = via_funnel or not ip.startswith(("127.", "::1"))
        head = _http_get(probe_host, port, "/")
        console = _http_get(probe_host, port, "/console")
        if "Werkzeug Debugger" in console or "__debugger__" in console:
            out.append(Finding("vuln", f"werkzeug_debugger:{port}",
                               f"Flask debugger console reachable on port {port}" +
                               (" from the INTERNET (Tailscale Funnel)" if via_funnel else
                                " from the network" if exposed else ""),
                               "critical" if exposed else "medium", "confirmed",
                               {"ip": ip, "port": port, "pid": c.pid, "process": pname, "via_funnel": via_funnel,
                                "why": "The Werkzeug debugger runs arbitrary Python on the server. It's PIN-protected, "
                                       "but PINs can be derived from server info leaked by other bugs.",
                                "fix": "Run with debug off: app.run(debug=False), unset FLASK_DEBUG, and in "
                                       "production serve through gunicorn behind nginx/caddy."},
                               mitre=["T1190", "T1059.006"]))
        elif exposed and re.search(r"^Server:\s*Werkzeug/", head, re.M | re.I):
            out.append(Finding("vuln", f"werkzeug_devserver:{port}",
                               f"Flask development server exposed on {ip}:{port}" +
                               (" via Tailscale Funnel" if via_funnel else ""), "medium", "confirmed",
                               {"ip": ip, "port": port, "process": pname, "via_funnel": via_funnel,
                                "fix": "The built-in server isn't meant for production. Serve with gunicorn "
                                       "(bound to 127.0.0.1) behind nginx/caddy, which also gives Aegida "
                                       "access logs to analyze."},
                               mitre=["T1190"]))
    return out


def collect() -> list[Finding]:
    out = _fix_findings()
    if IS_MAC:
        out += _mac_report_only()
    elif IS_LINUX:
        out += _linux_report_only()
    out += _flask_checks()
    return out
