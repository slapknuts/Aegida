"""Small helpers: platform detection, hashing, entropy, safe file reads."""
from __future__ import annotations

import hashlib
import math
import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Iterable, Optional

SYSTEM = platform.system()          # "Darwin" | "Linux" | "Windows"
IS_MAC = SYSTEM == "Darwin"
IS_LINUX = SYSTEM == "Linux"
IS_WIN = SYSTEM == "Windows"

MAX_HASH_BYTES = 256 * 1024 * 1024   # don't hash anything bigger than 256 MB


def env(name: str, default: str | None = None) -> str | None:
    """AEGIDA_<name>, falling back to the pre-rename SENTINEL_<name> (kept for one release)."""
    v = os.environ.get(f"AEGIDA_{name}")
    if v is None:
        v = os.environ.get(f"SENTINEL_{name}")
    return default if v is None else v


def sha256_file(path: Path) -> Optional[str]:
    try:
        if path.stat().st_size > MAX_HASH_BYTES:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def read_head(path: Path, n: int = 65536) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except (OSError, PermissionError):
        return b""


def read_text(path: Path, limit: int = 2_000_000) -> str:
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", errors="replace")
    except (OSError, PermissionError):
        return ""


def run(cmd: list[str], timeout: int = 30) -> str:
    """Run a command, return stdout; never raises. Commands are fixed lists, no shell."""
    if not shutil.which(cmd[0]):
        return ""
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    except OSError:
        return ""
    try:
        return p.communicate(timeout=timeout)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        try:                      # a process stuck in the kernel (e.g. lsof on a hung mount) ignores SIGKILL:
            p.communicate(timeout=3)   # give up on it instead of waiting forever like subprocess.run does
        except subprocess.TimeoutExpired:
            pass
        return ""
    except (subprocess.SubprocessError, OSError):
        return ""


def home_dirs() -> list[Path]:
    """All user homes we can see (root sees everyone; a user sees themself)."""
    homes: set[Path] = {Path.home()}
    base = {"Darwin": Path("/Users"), "Linux": Path("/home"),
            "Windows": Path(os.environ.get("SystemDrive", "C:") + "\\Users")}.get(SYSTEM)
    if base and base.exists():
        try:
            for p in base.iterdir():
                if p.is_dir() and not p.name.startswith((".", "Shared", "Public", "Default", "All Users")):
                    homes.add(p)
        except PermissionError:
            pass
    return sorted(homes)


def walk_files(roots: Iterable[Path], max_depth: int = 4, max_files: int = 20000,
               skip_dirs: tuple[str, ...] = ("node_modules", ".git", "__pycache__", ".venv",
                                             "Library/Caches")) -> Iterable[Path]:
    count = 0
    for root in roots:
        if not root.exists():
            continue
        root_depth = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dp = Path(dirpath)
            if len(dp.parts) - root_depth >= max_depth:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames
                           if d not in skip_dirs and not any(s in str(dp / d) for s in skip_dirs if "/" in s)]
            for fn in filenames:
                p = dp / fn
                if p.is_symlink():
                    continue
                yield p
                count += 1
                if count >= max_files:
                    return


def is_executable_bytes(head: bytes) -> Optional[str]:
    """Identify native executables / scripts by magic, regardless of extension."""
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MZ"):
        return "pe"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xcf"):
        return "macho"
    if head.startswith(b"#!"):
        return "script"
    return None


def is_world_writable_dir(path: Path) -> bool:
    try:
        return bool(path.stat().st_mode & 0o002)
    except OSError:
        return False
