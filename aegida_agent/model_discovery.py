"""Model files on disk: GGUF, safetensors, PyTorch/pickle, ONNX, Keras/H5 in model caches and server folders.

Two layers, like agent_inventory:
  classify(path, head, size)  pure: what a file is, from its first bytes (tested without a live machine)
  scan(roots, ...)            live: walk the roots within a budget and classify candidates

Safety rules:
  * Pickles are never loaded. Their opcodes are listed with pickletools and the imports they would perform are
    checked (a pickle runs those imports when loaded; that's how a model file carries code).
  * Only headers are read (GGUF key/values, safetensors JSON header, zip directory, the first MB of Keras/H5).
  * Default roots are model caches and server folders only. macOS privacy-protected folders (Desktop, Documents,
    Downloads) are left out so a scan never makes macOS ask the person at the Mac for permission.
"""
from __future__ import annotations

import io
import json
import os
import pickletools
import stat
import struct
import time
import zipfile
from pathlib import Path

from .model import Finding, SuggestedAction
from .util import IS_MAC, home_dirs, sha256_file

MODEL_EXT = {".gguf", ".ggml", ".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib",
             ".onnx", ".keras", ".h5", ".tflite"}
NEEDS_MAGIC = {".bin", ".h5"}           # common extensions that are only a model if the bytes say so
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "site-packages", "dist-packages", ".venv", "venv", ".tox",
             "quarantine", ".Trash", "Caches", "blobs-tmp"}
NETWORK_FS = {"nfs", "nfs4", "smbfs", "cifs", "afpfs", "webdav", "autofs", "devfs", "fuse", "fuse.sshfs", "sshfs",
              "osxfuse", "macfuse", "fusefs", "9p", "lifs", "devicefs"}
HEAD_BYTES = 1 << 20                    # 1 MB is enough for every header read here
MAX_PICKLE = 64 << 20                   # biggest pickle stream we parse (opcodes only)
MAX_GGUF_READ = 8 << 20

GGUF_FTYPE = {0: "F32", 1: "F16", 2: "Q4_0", 3: "Q4_1", 7: "Q8_0", 8: "Q5_0", 9: "Q5_1", 10: "Q2_K", 11: "Q3_K_S",
              12: "Q3_K_M", 13: "Q3_K_L", 14: "Q4_K_S", 15: "Q4_K_M", 16: "Q5_K_S", 17: "Q5_K_M", 18: "Q6_K",
              19: "IQ2_XXS", 20: "IQ2_XS", 21: "Q2_K_S", 22: "IQ3_XS", 23: "IQ3_XXS", 24: "IQ1_S", 25: "IQ4_NL",
              26: "IQ3_S", 27: "IQ3_M", 28: "IQ2_S", 29: "IQ2_M", 30: "IQ4_XS", 31: "IQ1_M", 32: "BF16"}

# imports a pickle may perform when loaded --------------------------------------------------------------------
DANGEROUS_MODULES = {"os", "posix", "nt", "subprocess", "sys", "socket", "shutil", "runpy", "importlib", "pty",
                     "commands", "webbrowser", "requests", "urllib", "urllib2", "urllib.request", "httplib",
                     "http.client", "ctypes", "marshal", "types", "code", "codeop", "multiprocessing", "asyncio",
                     "platform", "signal", "tempfile", "pdb", "bdb", "timeit", "cProfile", "profile", "pickle",
                     "_pickle", "dill", "cloudpickle", "torch.hub", "torch.jit", "torch.package", "numpy.f2py",
                     "numpy.testing", "builtins.eval", "subprocess.Popen"}
DANGEROUS_NAMES = {("builtins", n) for n in ("eval", "exec", "compile", "open", "__import__", "getattr", "setattr",
                                             "delattr", "globals", "locals", "vars", "input", "breakpoint", "apply")}
DANGEROUS_NAMES |= {("__builtin__", n) for _, n in DANGEROUS_NAMES} | {("operator", "attrgetter"),
                                                                        ("operator", "methodcaller")}
SAFE_BUILTINS = {"set", "frozenset", "slice", "bytearray", "complex", "range", "dict", "list", "tuple", "int",
                 "float", "bool", "str", "bytes", "object", "len"}
SAFE_PREFIXES = ("collections.", "torch._utils.", "torch.storage.", "torch.nn.", "torch._tensor.", "numpy.core.",
                 "numpy._core.", "numpy.dtype", "numpy.ndarray", "numpy.random._pickle.", "sklearn.", "xgboost.",
                 "lightgbm.", "scipy.sparse.", "pandas.core.", "_codecs.encode", "datetime.", "decimal.Decimal",
                 "fractions.Fraction", "uuid.UUID", "pathlib.", "copyreg._reconstructor", "enum.", "typing.")
SAFE_EXACT = {"torch.Size", "torch.device", "torch.dtype", "torch.float32", "torch.float16", "torch.bfloat16",
              "numpy.dtype", "numpy.ndarray", "numpy.float64", "numpy.int64", "numpy.float32",
              "torch.serialization._get_layout"}


def _import_verdict(module: str, name: str) -> str:
    """'dangerous', 'safe' or 'unknown' for one import a pickle would perform."""
    full = f"{module}.{name}"
    if module == "builtins" or module == "__builtin__":
        return "safe" if name in SAFE_BUILTINS else "dangerous"
    if (module, name) in DANGEROUS_NAMES or module in DANGEROUS_MODULES or full in DANGEROUS_MODULES \
            or module.split(".")[0] in {"os", "posix", "nt", "subprocess", "socket", "ctypes", "pty", "runpy"}:
        return "dangerous"
    if full in SAFE_EXACT or any(full.startswith(p) for p in SAFE_PREFIXES):
        return "safe"
    if module == "torch" and (name.endswith("Storage") or name.endswith("Tensor")):
        return "safe"
    return "unknown"


def pickle_imports(data: bytes) -> tuple[list[tuple[str, str]], str | None]:
    """Imports a pickle stream would perform, from its opcodes only (never unpickled). Returns (imports, error)."""
    imports: list[tuple[str, str]] = []
    recent: list = []          # values pushed lately (strings matter for STACK_GLOBAL)
    memo: dict = {}
    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(data)):
            n = op.name
            if n in ("GLOBAL", "INST"):
                mod, _, nm = str(arg).partition(" ")
                imports.append((mod, nm))
                recent.append(None)
            elif n == "STACK_GLOBAL":
                strs = [x for x in recent[-2:] if isinstance(x, str)]
                imports.append((strs[0], strs[1]) if len(strs) == 2 else ("?", "?"))
                recent.append(None)
            elif n in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "SHORT_BINSTRING", "BINSTRING",
                       "STRING"):
                recent.append(arg if isinstance(arg, str) else str(arg))
            elif n in ("BINPUT", "LONG_BINPUT", "PUT"):
                memo[arg] = recent[-1] if recent else None
            elif n == "MEMOIZE":
                memo[len(memo)] = recent[-1] if recent else None
            elif n in ("BINGET", "LONG_BINGET", "GET"):
                recent.append(memo.get(arg))
            elif n == "STOP":
                break
            else:
                recent.append(None)
            if len(recent) > 64:
                del recent[:32]
    except Exception as e:  # malformed or truncated stream: report what was seen so far
        return imports, f"{type(e).__name__}: {e}"[:120]
    return imports, None


def _pickle_report(streams: list[tuple[str, bytes]]) -> dict:
    dangerous, unknown, errors = set(), set(), []
    for label, data in streams:
        imps, err = pickle_imports(data)
        if err:
            errors.append(f"{label}: {err}")
        for mod, nm in imps:
            v = _import_verdict(mod, nm)
            if v == "dangerous":
                dangerous.add(f"{mod}.{nm}")
            elif v == "unknown":
                unknown.add(f"{mod}.{nm}")
    out = {"imports_dangerous": sorted(dangerous)[:20], "imports_unknown": sorted(unknown)[:20]}
    if errors:
        out["parse_errors"] = errors[:3]
    return out


# GGUF ----------------------------------------------------------------------------------------------------------
class _Trunc(Exception):
    pass


def _gguf_meta(buf: bytes) -> dict:
    """Key/values from a GGUF header (v1-v3). Stops quietly when the buffer runs out (big tokenizer arrays)."""
    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(buf):
            raise _Trunc
        b = buf[pos:pos + n]
        pos += n
        return b

    def u32():
        return struct.unpack("<I", take(4))[0]

    def u64():
        return struct.unpack("<Q", take(8))[0]

    if take(4) != b"GGUF":
        return {}
    ver = u32()
    count = (lambda: u32()) if ver == 1 else u64
    _tensors, nkv = count(), count()

    def gstr():
        n = count()
        if n > 1 << 20:
            raise _Trunc
        return take(n).decode("utf-8", "replace")

    scalar = {0: ("<B", 1), 1: ("<b", 1), 2: ("<H", 2), 3: ("<h", 2), 4: ("<I", 4), 5: ("<i", 4), 6: ("<f", 4),
              7: ("<?", 1), 10: ("<Q", 8), 11: ("<q", 8), 12: ("<d", 8)}

    def value(t):
        if t in scalar:
            f, n = scalar[t]
            return struct.unpack(f, take(n))[0]
        if t == 8:
            return gstr()
        if t == 9:
            et, n = u32(), count()
            if et in scalar:
                take(scalar[et][1] * n)
            else:
                for _ in range(n):
                    value(et)
            return f"[array of {n}]"
        raise _Trunc

    meta = {}
    try:
        for _ in range(min(nkv, 4096)):
            k = gstr()
            v = value(u32())
            if not str(v).startswith("[array"):
                meta[k] = v
    except (_Trunc, struct.error):
        pass
    return meta


def _gguf_summary(meta: dict) -> dict:
    arch = meta.get("general.architecture") or ""
    ft = meta.get("general.file_type")
    return {k: v for k, v in {
        "name": meta.get("general.name") or meta.get("general.basename"),
        "arch": arch or None,
        "params": meta.get("general.size_label"),
        "quant": GGUF_FTYPE.get(ft, f"type {ft}") if isinstance(ft, int) else None,
        "context": meta.get(f"{arch}.context_length") if arch else None,
    }.items() if v not in (None, "")}


# safetensors ---------------------------------------------------------------------------------------------------
def _safetensors_summary(head: bytes) -> dict | None:
    if len(head) < 8:
        return None
    n = struct.unpack("<Q", head[:8])[0]
    if not (2 <= n <= 100 << 20) or len(head) < 8 + min(n, 2):
        return None
    raw = head[8:8 + n]
    if len(raw) < n:
        return {"header_truncated": True}
    try:
        hdr = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(hdr, dict):
        return None
    meta = hdr.pop("__metadata__", None) or {}
    params, dtypes = 0, set()
    for t in hdr.values():
        if isinstance(t, dict) and isinstance(t.get("shape"), list):
            p = 1
            for d in t["shape"]:
                p *= int(d)
            params += p
            dtypes.add(str(t.get("dtype")))
    out = {"tensors": len(hdr), "dtypes": sorted(dtypes)[:6]}
    if params:
        out["params"] = f"{params / 1e9:.1f}B" if params >= 1e9 else f"{params / 1e6:.0f}M"
    if isinstance(meta, dict) and meta.get("format"):
        out["framework"] = str(meta["format"])[:20]
    return out


# classify --------------------------------------------------------------------------------------------------------
def classify(path: str, head: bytes, size: int, opener=None) -> dict | None:
    """What this file is, from its name and first bytes. `opener()` returns a binary file object for formats
    that need more than the head (zip pickles, long GGUF headers); tests pass fixtures instead of real files."""
    ext = os.path.splitext(path)[1].lower()
    entry: dict = {"path": path, "size": size}
    if head[:4] == b"GGUF":
        buf = head
        if opener and len(head) >= HEAD_BYTES:
            with opener() as f:
                buf = f.read(MAX_GGUF_READ)
        entry.update(format="gguf", **_gguf_summary(_gguf_meta(buf)))
        return entry
    if head[:4] in (b"lmgg", b"ggml", b"ggjt", b"ggmf", b"GGML") or ext == ".ggml":
        entry["format"] = "ggml"
        return entry
    if ext == ".safetensors":
        s = _safetensors_summary(head)
        if s is None:
            return None
        entry.update(format="safetensors", **s)
        return entry
    if head[:4] == b"PK\x03\x04" and ext in {".pt", ".pth", ".bin", ".ckpt", ".keras", ".zip", ".joblib", ".pkl"}:
        try:
            with (opener() if opener else io.BytesIO(head)) as f:
                z = zipfile.ZipFile(f)
                names = z.namelist()
                if ext == ".keras" or "config.json" in names and "model.weights.h5" in names:
                    cfg = z.read("config.json")[:4 << 20] if "config.json" in names else b""
                    entry["format"] = "keras"
                    if b'"Lambda"' in cfg:
                        entry["unsafe"] = ["Keras Lambda layer: holds Python code that runs when the model is "
                                           "loaded with safe_mode off"]
                    return entry
                pk = [n for n in names if n.endswith(".pkl")][:8]
                if not pk:
                    return None
                streams = []
                for n in pk:
                    info = z.getinfo(n)
                    if info.file_size <= MAX_PICKLE:
                        streams.append((n, z.read(n)))
                entry.update(format="pytorch", **_pickle_report(streams))
        except (zipfile.BadZipFile, OSError, KeyError):
            return None
        _pickle_unsafe(entry)
        return entry
    if head[:1] == b"\x80" and len(head) > 1 and 2 <= head[1] <= 5 and ext in MODEL_EXT:
        data = head
        if opener and size > len(head):
            with opener() as f:
                data = f.read(MAX_PICKLE)
        entry.update(format="pickle", **_pickle_report([(os.path.basename(path), data)]))
        _pickle_unsafe(entry)
        return entry
    if head[:8] == b"\x89HDF\r\n\x1a\n" and ext in {".h5", ".hdf5", ".keras"}:
        entry["format"] = "keras-h5"
        if b'"class_name": "Lambda"' in head or b'"class_name":"Lambda"' in head:
            entry["unsafe"] = ["Keras Lambda layer: holds Python code that runs when the model is loaded"]
        return entry
    if ext == ".onnx" and size > 0:
        entry["format"] = "onnx"
        return entry
    if ext == ".tflite" and head[4:8] == b"TFL3":
        entry["format"] = "tflite"
        return entry
    return None


def _pickle_unsafe(entry: dict) -> None:
    if entry.get("imports_dangerous"):
        entry["unsafe"] = [f"loading it would run: {', '.join(entry['imports_dangerous'][:5])}"]


# live scan -------------------------------------------------------------------------------------------------------
def default_roots(extra: list[str] | None = None) -> list[tuple[Path, str]]:
    """(folder, owner label). Model caches and server folders only, never macOS-protected personal folders."""
    roots: list[tuple[Path, str]] = []
    for h in home_dirs():
        for rel, owner in ((".cache/huggingface/hub", "Hugging Face cache"), (".lmstudio/models", "LM Studio"),
                           (".cache/lm-studio/models", "LM Studio"), (".ollama/models", "Ollama"),
                           (".cache/torch/hub", "PyTorch hub cache"), (".cache/whisper", "Whisper"),
                           (".cache/gpt4all", "GPT4All"), ("models", "models folder"), (".local/share/nomic.ai", "GPT4All"),
                           ("ComfyUI/models", "ComfyUI"), (".cache/comfyui", "ComfyUI")):
            roots.append((h / rel, owner))
    for p, owner in (("/usr/share/ollama/.ollama/models", "Ollama"), ("/var/lib/ollama", "Ollama"),
                     ("/opt", "/opt"), ("/srv", "/srv"), ("/models", "/models"),
                     ("/var/lib/docker/volumes", "Docker volume")):
        roots.append((Path(p), owner))
    for p in extra or []:
        roots.append((Path(p).expanduser(), "configured"))
    return [(p, o) for p, o in roots if p.is_dir()]


def _skip_mounts() -> set[str]:
    try:
        import psutil
        return {p.mountpoint for p in psutil.disk_partitions(all=True)
                if (p.fstype or "").lower() in NETWORK_FS and p.mountpoint not in ("/", "")}
    except Exception:
        return set()


def _protected(p: str) -> bool:
    if not IS_MAC:
        return False
    parts = Path(p).parts
    return (len(parts) >= 4 and parts[1] == "Users" and parts[3] in ("Desktop", "Documents", "Downloads", "Library",
                                                                     "Pictures", "Movies", "Music")) \
        or p.startswith(("/Volumes", "/System", "/private/var/folders", "/dev"))


def _ollama_names(root: Path) -> dict[str, str]:
    """blob digest -> 'name:tag', from Ollama's manifests."""
    out = {}
    man = root / "manifests"
    if not man.is_dir():
        return out
    for f in list(man.rglob("*"))[:2000]:
        if not f.is_file():
            continue
        try:
            m = json.loads(f.read_text()[:200_000])
        except (OSError, ValueError):
            continue
        rel = f.relative_to(man).parts
        name = (rel[-2] + ":" + rel[-1]) if len(rel) >= 2 else f.name
        if len(rel) >= 3 and rel[-3] not in ("library",):
            name = rel[-3] + "/" + name
        for layer in m.get("layers") or []:
            if str(layer.get("mediaType", "")).endswith(".model"):
                out[str(layer.get("digest", "")).replace(":", "-")] = name
    return out


def _hf_name(path: str) -> str | None:
    for part in Path(path).parts:
        if part.startswith("models--"):
            return part[len("models--"):].replace("--", "/")
    return None


def scan(roots: list[tuple[Path, str]] | None = None, max_entries: int = 200_000, max_candidates: int = 2000,
         max_seconds: float = 60.0, hash_all: bool = False, extra_roots: list[str] | None = None) -> dict:
    """Walk the roots and classify model files. Returns {'models': [...], 'stats': {...}}."""
    t0 = time.time()
    roots = roots if roots is not None else default_roots(extra_roots)
    skip = _skip_mounts()
    seen_real: set[str] = set()
    models: list[dict] = []
    entries = cands = 0
    stopped = ""
    for root, owner in roots:
        oll = _ollama_names(root) if owner == "Ollama" else {}
        for dp, dns, fns in os.walk(root, followlinks=False):
            if time.time() - t0 > max_seconds:
                stopped = "time budget"
                break
            dns[:] = [d for d in dns if d not in SKIP_DIRS and os.path.join(dp, d) not in skip
                      and not _protected(os.path.join(dp, d))
                      and not (d == "blobs" and "huggingface" in dp)]   # HF: read through the named snapshot links
            for fn in fns:
                entries += 1
                if entries > max_entries:
                    stopped = "entry budget"
                    break
                p = os.path.join(dp, fn)
                ext = os.path.splitext(fn)[1].lower()
                in_blobs = os.path.basename(dp) == "blobs"
                if ext not in MODEL_EXT and not in_blobs:
                    continue
                try:
                    st = os.stat(p)               # follows HF snapshot symlinks to the blob
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or (in_blobs and ext not in MODEL_EXT and st.st_size < 50 << 20):
                    continue
                real = os.path.realpath(p)
                if real in seen_real:
                    continue
                seen_real.add(real)
                cands += 1
                if cands > max_candidates:
                    stopped = "candidate budget"
                    break
                try:
                    with open(p, "rb") as f:
                        head = f.read(HEAD_BYTES)
                except OSError:
                    continue
                e = classify(p, head, st.st_size, opener=lambda p=p: open(p, "rb"))
                if not e:
                    continue
                e["owner"] = owner
                name = oll.get(fn) or _hf_name(p)
                if name and not e.get("name"):
                    e["name"] = name
                elif name:
                    e["repo"] = name
                e["other_writable"] = bool(st.st_mode & stat.S_IWOTH)
                e["mtime"] = int(st.st_mtime)
                if hash_all or e.get("unsafe"):
                    e["sha256"] = sha256_file(Path(p))
                models.append(e)
            if stopped:
                break
        if stopped:
            break
    models.sort(key=lambda m: (not m.get("unsafe"), -m["size"]))
    return {"models": models[:2000],
            "stats": {"roots": [str(r) for r, _ in roots], "entries": entries, "candidates": cands,
                      "seconds": round(time.time() - t0, 1), "stopped": stopped or None,
                      "total_bytes": sum(m["size"] for m in models)}}


_LAST: dict = {"ts": 0.0, "res": None}


def cached(max_age: float = 6 * 3600, **kw) -> dict:
    if _LAST["res"] is not None and time.time() - _LAST["ts"] < max_age:
        return _LAST["res"]
    res = scan(**kw)
    _LAST.update(ts=time.time(), res=res)
    return res


def findings(res: dict) -> list[Finding]:
    out = []
    for m in res.get("models") or []:
        if m.get("unsafe") and m.get("format") in ("pickle", "pytorch"):
            out.append(Finding(
                "model", f"unsafe_pickle:{m['path']}", f"Model file would run code when loaded: {Path(m['path']).name}",
                "high", "likely",
                {"path": m["path"], "format": m["format"], "size": m["size"], "owner": m.get("owner"),
                 "imports": m.get("imports_dangerous"), "sha256": m.get("sha256"),
                 "why": "Pickle-based model files (.pt, .bin, .ckpt, .pkl) run the imports they name when loaded. "
                        "These imports can run commands. Don't load it; get the model as .safetensors or GGUF. "
                        "Quarantine keeps a copy and can be restored."},
                mitre=["AML.T0010", "AML.T0011"],
                action=SuggestedAction("quarantine_file", m["path"], expect_sha256=m["sha256"]) if m.get("sha256") else None))
        elif m.get("unsafe"):
            out.append(Finding(
                "model", f"keras_lambda:{m['path']}", f"Keras model with embedded code: {Path(m['path']).name}",
                "medium", "heuristic",
                {"path": m["path"], "format": m["format"], "owner": m.get("owner"), "reasons": m["unsafe"]},
                mitre=["AML.T0011"]))
        if m.get("other_writable"):
            out.append(Finding(
                "model", f"writable_model:{m['path']}", f"Any account can replace this model: {Path(m['path']).name}",
                "medium", "confirmed",
                {"path": m["path"], "format": m.get("format"), "owner": m.get("owner"),
                 "why": "A world-writable model file can be swapped for a poisoned or code-carrying one. "
                        "Fix: chmod o-w on the file."},
                mitre=["AML.T0018"]))
    return out


def collect(cfg: dict | None = None, deep: bool = False) -> list[Finding]:  # pragma: no cover - live
    cfg = cfg or {}
    res = scan(extra_roots=cfg.get("model_roots"), hash_all=deep)
    _LAST.update(ts=time.time(), res=res)
    return findings(res)
