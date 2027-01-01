"""Intrusion indicators visible from the live process / socket table.

  - listening services, with extra weight on dangerous ones exposed beyond localhost
    (Ollama, Docker API, Redis, Jupyter, databases...)
  - interpreters/shells holding outbound connections (reverse-shell pattern)
  - processes whose executable was deleted from disk, or that run from temp/shm (fileless)
"""
from __future__ import annotations

import os
import re

import psutil

from ..model import Finding, SuggestedAction
from ..util import IS_LINUX, IS_MAC, run

DANGEROUS_PORTS = {
    11434: "Ollama API (anyone who reaches it can run/pull models and read prompts)",
    2375: "Docker API without TLS (= root on the host)",
    2376: "Docker API",
    6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 5432: "PostgreSQL", 3306: "MySQL",
    8888: "Jupyter", 8080: "HTTP alt / dev server", 5000: "dev server / Flask",
    7860: "Gradio/AI web UI", 8188: "ComfyUI", 3000: "dev server / Open WebUI",
    5900: "VNC", 23: "telnet", 445: "SMB", 139: "NetBIOS",
}
SHELLS = re.compile(r"^(ba|z|k|c|tc|fi|da)?sh$|^(python[0-9.]*|perl|ruby|php|node|nc|ncat|socat|"
                    r"telnet|powershell|pwsh|osascript)$", re.I)
LOCAL = ("127.", "::1", "localhost")


def _conns():
    try:
        return psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        return None


def _mac_lsof() -> list[dict]:
    """macOS fallback when not root: lsof sees the current user's sockets."""
    rows = []
    for line in run(["lsof", "-b", "-w", "-nP", "-iTCP", "-sTCP:LISTEN,ESTABLISHED", "-F", "pcnT"], timeout=30).splitlines():
        if line.startswith("p"):
            cur = {"pid": int(line[1:])}
        elif line.startswith("c"):
            cur["name"] = line[1:]
        elif line.startswith("n"):
            cur = dict(cur)
            cur["addr"] = line[1:]
        elif line.startswith("TST="):
            cur["status"] = line[4:]
            rows.append(cur)
    return rows


def collect() -> list[Finding]:
    out: list[Finding] = []
    conns = _conns()
    listeners: dict[tuple, dict] = {}
    if conns is not None:
        for c in conns:
            if not c.laddr:
                continue
            name = ""
            if c.pid:
                try:
                    name = psutil.Process(c.pid).name()
                except psutil.Error:
                    pass
            if c.status == psutil.CONN_LISTEN:
                listeners[(c.laddr.ip, c.laddr.port)] = {"pid": c.pid, "name": name}
            elif c.status == psutil.CONN_ESTABLISHED and c.raddr and SHELLS.match(name or ""):
                if not c.raddr.ip.startswith(LOCAL):
                    out.append(Finding("network", f"shell_conn:{name}:{c.raddr.ip}:{c.raddr.port}",
                                       f"{name} (pid {c.pid}) has an outbound connection to "
                                       f"{c.raddr.ip}:{c.raddr.port}",
                                       "high", "heuristic",
                                       {"pid": c.pid, "name": name, "remote": f"{c.raddr.ip}:{c.raddr.port}",
                                        "local": f"{c.laddr.ip}:{c.laddr.port}",
                                        "note": "reverse-shell pattern; legit for package managers, "
                                                "dev tools, agents [VERIFY]"},
                                       mitre=["T1059", "T1071"],
                                       action=SuggestedAction("kill_process", str(c.pid), expect_name=name)))
    elif IS_MAC:
        for r in _mac_lsof():
            if r.get("status") == "LISTEN" and "addr" in r:
                ip, _, port = r["addr"].rpartition(":")
                if port.isdigit():
                    listeners[(ip.strip("[]"), int(port))] = {"pid": r["pid"], "name": r.get("name", "")}

    for (ip, port), info in sorted(listeners.items(), key=lambda kv: kv[0][1]):
        exposed = not (ip.startswith(LOCAL))
        danger = DANGEROUS_PORTS.get(port)
        if danger and exposed:
            sev, conf = ("critical" if port in (2375, 11434) else "high"), "confirmed"
        elif exposed:
            sev, conf = "low", "confirmed"
        else:
            sev, conf = "info", "confirmed"
        title = f"{info['name'] or 'unknown'} listening on {ip}:{port}"
        if danger:
            title += f" — {danger.split(' (')[0]}"
        out.append(Finding("network", f"listen:{ip}:{port}:{info['name']}", title, sev, conf,
                           {"ip": ip, "port": port, "pid": info["pid"], "process": info["name"],
                            "exposed_beyond_localhost": exposed, "why_it_matters": danger},
                           mitre=["T1133"] if exposed else []))

    # fileless / temp-resident processes
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username"]):
        exe = p.info.get("exe") or ""
        deleted = False
        if IS_LINUX:
            try:
                link = os.readlink(f"/proc/{p.pid}/exe")
                deleted = link.endswith(" (deleted)")
                exe = link
            except OSError:
                pass
        in_tmp = bool(re.match(r"^(/tmp/|/var/tmp/|/dev/shm/|/private/tmp/|/private/var/folders/.*/T/)", exe))
        if deleted or in_tmp:
            # package upgrades leave (deleted) exes for long-running daemons; flag but don't overstate
            why = "executable deleted from disk while running" if deleted else "running from temp location"
            out.append(Finding("network", f"proc:{p.info.get('name')}:{exe}",
                               f"{p.info.get('name')} (pid {p.pid}): {why}",
                               "high" if in_tmp or "/memfd:" in exe else "medium", "heuristic",
                               {"pid": p.pid, "exe": exe, "user": p.info.get("username"),
                                "cmdline": " ".join(p.info.get("cmdline") or [])[:500],
                                "note": "after a package upgrade, restart the service to clear this [VERIFY]"
                                        if deleted else ""},
                               mitre=["T1620"] if deleted else ["T1036"],
                               action=SuggestedAction("kill_process", str(p.pid),
                                                      expect_name=p.info.get("name"))))
    return out
