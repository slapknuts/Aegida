"""Signing keys are stored wrapped; the master key lives outside console.db."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegida_agent.signing import verify  # noqa: E402
from aegida_console import keystore as ks, server  # noqa: E402
from aegida_console.db import DB  # noqa: E402

KEY = "11" * 32


class Mem:
    name = "memory"

    def __init__(self):
        self.v = None

    def get(self):
        return self.v

    def put(self, k):
        self.v = k


class T(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.db = DB(self.d / "console.db")
        self.k = ks.Keystore(Mem())

    def add(self, aid, key):
        self.db.x("INSERT INTO agents(id,hostname,sign_key) VALUES(?,?,?)", (aid, aid, key))

    def test_roundtrip_and_no_plaintext(self):
        w = self.k.wrap("a1", KEY)
        self.assertTrue(w.startswith("w1:"))
        self.assertNotIn(KEY, w)
        self.assertEqual(self.k.unwrap("a1", w), KEY)

    def test_row_swapped_between_agents_is_refused(self):
        w = self.k.wrap("a1", KEY)
        with self.assertRaises(ks.KeystoreError):
            self.k.unwrap("a2", w)

    def test_other_master_key_is_refused(self):
        w = self.k.wrap("a1", KEY)
        with self.assertRaises(ks.KeystoreError):
            ks.Keystore(Mem()).unwrap("a1", w)            # fresh, different master

    def test_missing_master_key_never_silently_recreated_for_unwrap(self):
        k2 = ks.Keystore(Mem())
        with self.assertRaises(ks.KeystoreError):
            k2.unwrap("a1", "w1:" + "00" * 32 + ":" + "00" * 16)
        self.assertIsNone(k2.backend.v)

    def test_migrate_is_idempotent(self):
        self.add("a1", KEY)
        self.add("a2", "22" * 32)
        self.assertEqual(self.k.migrate(self.db), 2)
        self.assertEqual(self.k.migrate(self.db), 0)
        rows = {r["id"]: r["sign_key"] for r in self.db.q("SELECT id, sign_key FROM agents")}
        self.assertNotIn(KEY, " ".join(rows.values()))
        self.assertEqual(self.k.unwrap("a1", rows["a1"]), KEY)

    def test_console_signs_with_the_unwrapped_key(self):
        app = server.App(self.d, self.k)
        self.add("a1", KEY)                               # pre-migration row: signing migrates it first
        app.queue_command("a1", "scan", {})
        c = self.db.q("SELECT payload, sig FROM commands")[0]
        import json
        self.assertTrue(verify(KEY, json.loads(c["payload"]), c["sig"])[0])
        self.assertTrue(ks.is_wrapped(self.db.q("SELECT sign_key FROM agents")[0]["sign_key"]))

    def test_keyfile_mode_600(self):
        kf = ks.KeyFile(self.d / "m.key")
        ks.Keystore(kf).master(create=True)
        self.assertEqual((self.d / "m.key").stat().st_mode & 0o777, 0o600)

    def test_keychain_secret_goes_via_stdin(self):
        calls = []

        def fake_run(argv, **kw):
            calls.append((argv, kw.get("input")))
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(ks.subprocess, "run", fake_run):
            ks.Keychain.put(bytes.fromhex(KEY))
        argv, stdin = calls[0]
        self.assertEqual(argv, ["/usr/bin/security", "-i"])
        self.assertNotIn(KEY, " ".join(argv))
        self.assertIn(KEY, stdin)

    def test_demo_and_tests_never_use_keychain(self):
        self.assertIsInstance(ks.backend_for(self.d, demo=True), ks.KeyFile)
        self.assertIsInstance(server.App(self.d).keys.backend, ks.KeyFile)


if __name__ == "__main__":
    unittest.main()
