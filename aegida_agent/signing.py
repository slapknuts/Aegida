"""HMAC signing for console->agent commands.

The bearer token authenticates agent<->console traffic. A *separate* signing key, exchanged
once at enrollment and never sent again, signs every command. Someone who steals the token
(or MITMs the link) still can't forge a quarantine/kill/disable order.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time

MAX_AGE = 3600  # an approved command is valid for one hour


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def sign(key: str, payload: dict) -> str:
    return hmac.new(bytes.fromhex(key), canonical(payload), hashlib.sha256).hexdigest()


def verify(key: str, payload: dict, sig: str, now: float | None = None) -> tuple[bool, str]:
    exp = sign(key, payload)
    if not hmac.compare_digest(exp, sig or ""):
        return False, "bad signature"
    issued = payload.get("issued_at", 0)
    now = now or time.time()
    if issued > now + 300 or now - issued > MAX_AGE:
        return False, "command expired or from the future"
    return True, "ok"
