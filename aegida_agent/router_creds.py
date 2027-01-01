"""Router logins, stored encrypted on the agent's machine only.

`sudo aegida-agent routers --login IP` asks for the username and password (hidden), signs in once to prove they
work, then stores them with `systemd-creds encrypt --with-key=host+tpm2`: decrypting needs root on this machine AND
its TPM chip, so a copied file or a backup is useless anywhere else. The credential is bound to its name
(router-<ip>), so files can't be swapped between routers. Decrypted only in memory at the moment of use.

Logins never leave this machine: not in inventory, findings, logs, error messages or fix records. Everything that
might echo text from a router goes through scrub() first.
"""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
from pathlib import Path

DIRNAME = "router-creds"


class CredError(Exception):
    pass


def _dir(state_dir: Path) -> Path:
    return Path(state_dir) / DIRNAME


def _ip(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        raise CredError(f"not an IP address: {ip!r}") from None
    if not a.is_private:
        raise CredError(f"{ip} isn't a private (LAN) address; router logins are only for routers on your own network")
    return str(a)


def _name(ip: str) -> str:
    return "router-" + ip.replace(":", "_")


# backend: systemd-creds. Tests swap BACKEND for a fake with the same two functions.
class SystemdCreds:
    @staticmethod
    def available() -> bool:
        return shutil.which("systemd-creds") is not None

    @staticmethod
    def encrypt(name: str, data: bytes, out: Path) -> None:
        tmp = out.with_suffix(".tmp")
        for key in ("host+tpm2", "host"):          # host-only if the TPM can't be used (said so at --login)
            r = subprocess.run(["systemd-creds", "encrypt", f"--with-key={key}", f"--name={name}", "-", str(tmp)],
                               input=data, capture_output=True, timeout=60)
            if r.returncode == 0:
                os.chmod(tmp, 0o600)
                tmp.replace(out)
                SystemdCreds.last_key = key
                return
        tmp.unlink(missing_ok=True)
        raise CredError(f"systemd-creds encrypt failed: {r.stderr.decode(errors='replace').strip()[:300]}")

    @staticmethod
    def decrypt(name: str, path: Path) -> bytes:
        r = subprocess.run(["systemd-creds", "decrypt", f"--name={name}", str(path), "-"],
                           capture_output=True, timeout=60)
        if r.returncode != 0:
            raise CredError(f"couldn't decrypt the stored login for this router "
                            f"({r.stderr.decode(errors='replace').strip()[:200]}); run --login again")
        return r.stdout

    last_key = ""


BACKEND = SystemdCreds


def save(state_dir: Path, ip: str, username: str, password: str, kind: str) -> str:
    ip = _ip(ip)
    if not BACKEND.available():
        raise CredError("storing router logins needs systemd-creds (Linux with systemd 250+); "
                        "run router logins from your Linux agent (your server)")
    if not username or not password or len(username) > 128 or len(password) > 256:
        raise CredError("username and password are required")
    if kind not in ("netgear", "openwrt"):
        raise CredError(f"unknown router kind {kind!r}")
    d = _dir(state_dir)
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    BACKEND.encrypt(_name(ip), json.dumps({"username": username, "password": password, "kind": kind}).encode(),
                    d / f"{ip}.cred")
    return BACKEND.last_key


def load(state_dir: Path, ip: str) -> dict | None:
    """{'username', 'password', 'kind'} or None when no login is stored."""
    ip = _ip(ip)
    p = _dir(state_dir) / f"{ip}.cred"
    if not p.exists():
        return None
    try:
        return json.loads(BACKEND.decrypt(_name(ip), p))
    except ValueError:
        raise CredError("the stored login is unreadable; run --login again") from None


def delete(state_dir: Path, ip: str) -> bool:
    ip = _ip(ip)
    d = _dir(state_dir)
    found = False
    for f in (d / f"{ip}.cred", d / f"{ip}.pin"):
        if f.exists():
            f.unlink()
            found = True
    return found


def stored(state_dir: Path) -> list[str]:
    d = _dir(state_dir)
    return sorted(f.stem for f in d.glob("*.cred")) if d.exists() else []


# certificate pins (not secret, kept beside the credential)
def get_pin(state_dir: Path, ip: str) -> str | None:
    p = _dir(state_dir) / f"{_ip(ip)}.pin"
    return p.read_text().strip() if p.exists() else None


def set_pin(state_dir: Path, ip: str, fp: str) -> None:
    d = _dir(state_dir)
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{_ip(ip)}.pin").write_text(fp + "\n")


def scrub(text: str, *secrets: str | None) -> str:
    """Remove secrets from text that may come back from a router or an exception."""
    out = str(text)
    for s in secrets:
        if s and len(s) >= 3:
            out = out.replace(s, "•••")
    return out
