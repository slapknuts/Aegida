"""Agent signing keys, kept out of plain text in console.db.

Each agent's HMAC signing key is stored wrapped:  "w1:" + hex(key XOR pad) + ":" + hex(tag)
  pad = HMAC-SHA256(master, "aegida-wrap-v1:" + agent_id)      (32 bytes, unique per agent)
  tag = HMAC-SHA256(master, "aegida-tag-v1:" + agent_id + ":" + hex(wrapped))[:16]
The master key (32 random bytes) lives outside the database:
  * macOS: the login Keychain, generic password  service "Aegida console", account "signing-master"
  * elsewhere, or --demo: <state>/signing-master.key (mode 600)  - the demo console has no real agents
So a copied console.db, a backup of it, or a stolen Time Machine snapshot of it can't sign commands.

The agents don't change: they keep the same HMAC key they got at enrollment, so nothing is re-enrolled.
Standard library only (HMAC-SHA256 as a keyed pad is sound here: one 32-byte key per agent id, never reused).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import platform
import secrets
import subprocess
from pathlib import Path

PREFIX = "w1:"
SERVICE, ACCOUNT = "Aegida console", "signing-master"


class KeystoreError(Exception):
    pass


# ---------------------------------------------------------------------------------------------- master key
class Keychain:
    """macOS login Keychain through /usr/bin/security. The secret goes in on stdin (security -i), never argv."""
    name = "macOS Keychain"

    @staticmethod
    def get() -> bytes | None:
        r = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", SERVICE, "-a", ACCOUNT, "-w"],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return None
        v = r.stdout.strip()
        if len(v) != 64:
            raise KeystoreError("the Keychain item 'Aegida console' isn't a 32-byte hex key")
        return bytes.fromhex(v)

    @staticmethod
    def put(key: bytes) -> None:
        cmd = f'add-generic-password -s "{SERVICE}" -a "{ACCOUNT}" -l "{SERVICE} signing master key" -w {key.hex()}\n'
        r = subprocess.run(["/usr/bin/security", "-i"], input=cmd, capture_output=True, text=True, timeout=30)
        if r.returncode != 0 or "error" in (r.stderr + r.stdout).lower():
            raise KeystoreError(f"couldn't save the master key to the Keychain: {(r.stderr or r.stdout).strip()[:200]}")


class KeyFile:
    name = "key file"

    def __init__(self, path: Path):
        self.path = path

    def get(self) -> bytes | None:
        if not self.path.exists():
            return None
        v = self.path.read_text().strip()
        if len(v) != 64:
            raise KeystoreError(f"{self.path} isn't a 32-byte hex key")
        return bytes.fromhex(v)

    def put(self, key: bytes) -> None:
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(key.hex() + "\n")
        tmp.replace(self.path)


def backend_for(state: Path, demo: bool = False):
    if platform.system() == "Darwin" and not demo and os.environ.get("AEGIDA_KEYSTORE") != "file":
        return Keychain
    return KeyFile(state / "signing-master.key")


class Keystore:
    def __init__(self, backend):
        self.backend = backend
        self._master: bytes | None = None

    def master(self, create: bool = False) -> bytes:
        if self._master is None:
            m = self.backend.get()
            if m is None:
                if not create:
                    raise KeystoreError(f"no signing master key in the {self.backend.name}; agents can't be sent "
                                        "commands until it's restored (see README: 'Signing keys')")
                m = secrets.token_bytes(32)
                self.backend.put(m)
                if self.backend.get() != m:
                    raise KeystoreError("saved the master key but couldn't read it back")
            self._master = m
        return self._master

    # wrap / unwrap ---------------------------------------------------------------------------------------
    def _pad(self, aid: str) -> bytes:
        return hmac.new(self.master(), b"aegida-wrap-v1:" + aid.encode(), hashlib.sha256).digest()

    def _tag(self, aid: str, wrapped_hex: str) -> str:
        return hmac.new(self.master(), f"aegida-tag-v1:{aid}:{wrapped_hex}".encode(), hashlib.sha256).hexdigest()[:32]

    def wrap(self, aid: str, key_hex: str) -> str:
        self.master(create=True)                  # the first enrollment creates the master key; unwrap never does
        key = bytes.fromhex(key_hex)
        if len(key) != 32:
            raise KeystoreError("signing keys are 32 bytes")
        w = bytes(a ^ b for a, b in zip(key, self._pad(aid))).hex()
        return f"{PREFIX}{w}:{self._tag(aid, w)}"

    def unwrap(self, aid: str, stored: str) -> str:
        if not is_wrapped(stored):
            raise KeystoreError(f"agent {aid}: signing key is still in plain text (run the console once to migrate)")
        w, tag = stored[len(PREFIX):].split(":", 1)
        if not hmac.compare_digest(tag, self._tag(aid, w)):
            raise KeystoreError(f"agent {aid}: wrapped signing key doesn't match the master key "
                                "(wrong Keychain item, or the row was copied from another agent)")
        return bytes(a ^ b for a, b in zip(bytes.fromhex(w), self._pad(aid))).hex()

    def migrate(self, db) -> int:
        """Wrap every plain-text key in place. Idempotent. Returns how many rows changed."""
        rows = [r for r in db.q("SELECT id, sign_key FROM agents") if r["sign_key"] and not is_wrapped(r["sign_key"])]
        if not rows:
            return 0
        self.master(create=True)
        for r in rows:
            db.x("UPDATE agents SET sign_key=? WHERE id=?", (self.wrap(r["id"], r["sign_key"]), r["id"]))
        return len(rows)


def is_wrapped(v: str | None) -> bool:
    return bool(v) and v.startswith(PREFIX)
