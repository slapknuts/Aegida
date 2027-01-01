"""Collector registry. Each collector returns list[Finding]; failures are isolated."""
from __future__ import annotations

import time
import traceback
from pathlib import Path

from .. import agent_inventory, ai_netscan, frontdoor_stats, model_discovery, routers, stig
from ..model import Finding
from . import ai_guard, auth, docker, exposure, files, keylogger, network, persistence, shells, vuln

ALL = ("persistence", "keylogger", "file", "network", "shell", "exposure", "docker", "auth", "ai_guard", "agents", "models",
       "ai_net", "routers", "frontdoor", "vuln", "stig")


def run_all(cfg: dict, only: tuple[str, ...] = ALL, deep: bool = False) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    meta: dict = {"started": time.time(), "collectors": {}}
    jobs = {
        "persistence": lambda: persistence.collect(),
        "keylogger": lambda: keylogger.collect(),
        "file": lambda: files.collect(deep=deep),
        "network": lambda: network.collect(),
        "shell": lambda: shells.collect(deep=deep),
        "auth": lambda: auth.collect(hours=cfg.get("auth_hours", 24), web_logs=cfg.get("web_logs")),
        "vuln": lambda: vuln.collect(),
        "exposure": lambda: exposure.collect(),
        "docker": lambda: docker.collect(),
        "models": lambda: model_discovery.collect(cfg, deep=deep),
        "ai_net": lambda: ai_netscan.collect(cfg),
        "frontdoor": lambda: frontdoor_stats.collect(),
        "routers": lambda: routers.collect(cfg, Path(cfg["_state_dir"]) if cfg.get("_state_dir") else None),
        "agents": lambda: agent_inventory.collect(),
        "stig": lambda: stig.collect(Path(cfg["_state_dir"]) if cfg.get("_state_dir") else None),
        "ai_guard": lambda: ai_guard.collect(
            [Path(p).expanduser() for p in cfg["ai_scan_roots"]] if cfg.get("ai_scan_roots") else None),
    }
    for name in only:
        t0 = time.time()
        try:
            res = jobs[name]()
            findings += res
            meta["collectors"][name] = {"ok": True, "count": len(res), "secs": round(time.time() - t0, 2)}
        except Exception as e:  # one broken collector must not kill the scan
            meta["collectors"][name] = {"ok": False, "error": f"{type(e).__name__}: {e}",
                                        "trace": traceback.format_exc()[-1500:]}
    # de-duplicate by id (same item can be seen by two collectors)
    uniq: dict[str, Finding] = {}
    for f in findings:
        uniq.setdefault(f.id, f)
    meta["finished"] = time.time()
    return list(uniq.values()), meta
