"""Finding model shared by every collector, the action engine and the console."""
from __future__ import annotations

import hashlib
import json
import socket
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")
# confidence tells the reader how much to trust the finding.
#   confirmed  - direct evidence (e.g. a known-bad hash, an exposed port we connected to)
#   likely     - strong indicator, small false-positive rate
#   heuristic  - pattern match; printed with a [VERIFY] tag in reports
CONFIDENCES = ("confirmed", "likely", "heuristic")
ACTION_TYPES = ("quarantine_file", "disable_persistence", "kill_process", "apply_fix")


@dataclass
class SuggestedAction:
    type: str                      # one of ACTION_TYPES
    target: str                    # path, persistence id, or pid
    expect_sha256: Optional[str] = None   # file must still hash to this before acting
    expect_name: Optional[str] = None     # process must still have this name before kill
    platform_hint: Optional[str] = None   # e.g. "launchd", "systemd", "run_key"
    extra: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.type not in ACTION_TYPES:
            raise ValueError(f"unknown action type {self.type}")


@dataclass
class Finding:
    category: str                  # persistence | keylogger | file | network | shell | auth | ai_guard | vuln
    key: str                       # stable identity within category (path, label, port...)
    title: str
    severity: str
    confidence: str
    evidence: dict[str, Any] = field(default_factory=dict)
    action: Optional[SuggestedAction] = None
    host: str = field(default_factory=socket.gethostname)
    observed_at: float = field(default_factory=time.time)
    new_since_baseline: Optional[bool] = None
    mitre: list[str] = field(default_factory=list)   # ATT&CK technique ids

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity}")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"bad confidence {self.confidence}")

    @property
    def id(self) -> str:
        """Stable id: same item on same host -> same id across scans."""
        raw = f"{self.host}|{self.category}|{self.key}".encode()
        return hashlib.sha256(raw).hexdigest()[:16]

    @property
    def fingerprint(self) -> str:
        """Changes when the evidence changes (used for baseline diffing)."""
        raw = json.dumps(self.evidence, sort_keys=True, default=str).encode()
        return hashlib.sha256(raw).hexdigest()[:16]

    def to_dict(self) -> dict:
        from .controls_map import for_finding
        d = asdict(self)
        d["id"] = self.id
        d["fingerprint"] = self.fingerprint   # computed from self.evidence, so adding controls below doesn't change it
        if "controls" not in d["evidence"]:
            ctrls = for_finding(self.category, self.key)
            if ctrls:
                d["evidence"]["controls"] = ctrls
        return d


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s)
