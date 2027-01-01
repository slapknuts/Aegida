"""Model files on disk. Fixtures are built here from raw bytes; no pickle is ever loaded."""
import io
import json
import os
import pickle
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegida_agent import model_discovery as md  # noqa: E402


def gguf(kv: dict) -> bytes:
    def s(x):
        b = x.encode()
        return struct.pack("<Q", len(b)) + b
    out = b"GGUF" + struct.pack("<I", 3) + struct.pack("<Q", 0) + struct.pack("<Q", len(kv))
    for k, v in kv.items():
        out += s(k)
        if isinstance(v, str):
            out += struct.pack("<I", 8) + s(v)
        else:
            out += struct.pack("<I", 4) + struct.pack("<I", v)
    return out


def safetensors(tensors: dict) -> bytes:
    h = json.dumps(tensors).encode()
    return struct.pack("<Q", len(h)) + h + b"\0" * 16


# A pickle that would call posix.system("id") if loaded: PROTO 4, STACK_GLOBAL from two strings, REDUCE.
EVIL = (b"\x80\x04" + b"\x8c\x05posix\x94" + b"\x8c\x06system\x94" + b"\x93\x94"
        + b"\x8c\x02id\x94" + b"\x85\x94" + b"R\x94" + b".")
# Old-style GLOBAL opcode, as torch.save writes for real tensors.
BENIGN = pickle.dumps({"weight": [1.0, 2.0], "step": 3}, protocol=2) \
    + b""  # dict/list/float only: no imports at all


class Classify(unittest.TestCase):
    def test_gguf_header(self):
        e = md.classify("/m/x.gguf", gguf({"general.architecture": "llama", "general.name": "Tiny",
                                            "general.file_type": 15, "llama.context_length": 8192}), 100)
        self.assertEqual((e["format"], e["name"], e["quant"], e["context"]), ("gguf", "Tiny", "Q4_K_M", 8192))

    def test_gguf_by_magic_without_extension(self):
        self.assertEqual(md.classify("/blobs/sha256-ab", gguf({}), 10)["format"], "gguf")

    def test_safetensors(self):
        e = md.classify("/m/model.safetensors", safetensors(
            {"a": {"dtype": "F16", "shape": [1000, 1000], "data_offsets": [0, 1]}, "__metadata__": {"format": "pt"}}), 50)
        self.assertEqual((e["format"], e["tensors"], e["params"], e["framework"]), ("safetensors", 1, "1M", "pt"))
        self.assertIsNone(md.classify("/m/bad.safetensors", b"\xff" * 64, 64))

    def test_evil_pickle_flagged_never_loaded(self):
        e = md.classify("/m/evil.pkl", EVIL, len(EVIL))
        self.assertEqual(e["format"], "pickle")
        self.assertIn("posix.system", e["imports_dangerous"])
        self.assertTrue(e["unsafe"])

    def test_benign_pickle(self):
        e = md.classify("/m/ok.pkl", BENIGN, len(BENIGN))
        self.assertEqual(e["imports_dangerous"], [])
        self.assertNotIn("unsafe", e)

    def test_global_opcode_and_verdicts(self):
        data = b"\x80\x02cos\nsystem\nq\x00."
        imps, _ = md.pickle_imports(data)
        self.assertEqual(imps, [("os", "system")])
        self.assertEqual(md._import_verdict("builtins", "eval"), "dangerous")
        self.assertEqual(md._import_verdict("builtins", "set"), "safe")
        self.assertEqual(md._import_verdict("torch._utils", "_rebuild_tensor_v2"), "safe")
        self.assertEqual(md._import_verdict("collections", "OrderedDict"), "safe")
        self.assertEqual(md._import_verdict("mylib.thing", "Foo"), "unknown")

    def test_pytorch_zip(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("archive/data.pkl", EVIL)
            z.writestr("archive/version", "3")
        raw = buf.getvalue()
        e = md.classify("/m/model.pt", raw[:md.HEAD_BYTES], len(raw), opener=lambda: io.BytesIO(raw))
        self.assertEqual(e["format"], "pytorch")
        self.assertTrue(e["unsafe"])

    def test_keras_lambda(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("config.json", json.dumps({"layers": [{"class_name": "Lambda"}]}))
            z.writestr("model.weights.h5", b"x")
        raw = buf.getvalue()
        e = md.classify("/m/m.keras", raw, len(raw), opener=lambda: io.BytesIO(raw))
        self.assertEqual(e["format"], "keras")
        self.assertTrue(e["unsafe"])

    def test_truncated_pickle_is_reported_not_raised(self):
        e = md.classify("/m/t.pt", EVIL[:20], 20)
        self.assertEqual(e["format"], "pickle")
        self.assertIn("parse_errors", e)

    def test_random_bin_is_not_a_model(self):
        self.assertIsNone(md.classify("/x/data.bin", b"hello world" * 10, 110))


class Scan(unittest.TestCase):
    def test_scan_and_findings(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "ok.gguf").write_bytes(gguf({"general.name": "Ok"}))
            (p / "evil.pt").write_bytes(EVIL)
            (p / "node_modules").mkdir()
            (p / "node_modules" / "skip.gguf").write_bytes(gguf({}))
            w = p / "shared.safetensors"
            w.write_bytes(safetensors({"a": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}))
            os.chmod(w, 0o666)
            os.symlink(p / "ok.gguf", p / "link.gguf")          # same file twice: listed once
            res = md.scan(roots=[(p, "test")])
            names = sorted(Path(m["path"]).name for m in res["models"])
            self.assertEqual(len(names), 3, names)
            self.assertNotIn("skip.gguf", names)
            self.assertTrue(res["models"][0].get("unsafe"))       # unsafe sorted first
            self.assertEqual(len(res["models"][0]["sha256"]), 64)
            keys = sorted(f.key.split(":")[0] for f in md.findings(res))
            self.assertEqual(keys, ["unsafe_pickle", "writable_model"])
            act = next(f for f in md.findings(res) if f.key.startswith("unsafe_pickle")).action
            self.assertEqual(act.type, "quarantine_file")

    def test_budget_stops(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(5):
                Path(d, f"m{i}.gguf").write_bytes(gguf({}))
            res = md.scan(roots=[(Path(d), "t")], max_candidates=2)
            self.assertEqual(res["stats"]["stopped"], "candidate budget")


if __name__ == "__main__":
    unittest.main()
