"""Baseline store: first scan records what 'normal' looks like; later scans flag what's new or changed.

Persistence and listening-port checks are far more useful as diffs than as absolute lists:
a fresh LaunchAgent that appeared last night matters more than the 40 that shipped with the OS.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .model import Finding


class Baseline:
    def __init__(self, path: Path):
        self.path = path
        self.data: dict = {"created": None, "items": {}}
        if path.exists():
            try:
                self.data = json.loads(path.read_text())
            except (OSError, json.JSONDecodeError):
                pass

    @property
    def exists(self) -> bool:
        return bool(self.data.get("created"))

    def annotate(self, findings: list[Finding]) -> None:
        """Set new_since_baseline on each finding (None if no baseline yet)."""
        items = self.data.get("items", {})
        for f in findings:
            if not self.exists:
                f.new_since_baseline = None
                continue
            prev = items.get(f.id)
            f.new_since_baseline = prev is None or prev != f.fingerprint

    def rebuild(self, findings: list[Finding]) -> None:
        self.data = {"created": time.time(),
                     "items": {f.id: f.fingerprint for f in findings}}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=1))
        os.replace(tmp, self.path)
