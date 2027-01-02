"""An item whose action was already approved says so, and says how to undo it."""
import json
import tempfile
import unittest
from pathlib import Path

from aegida_agent.collectors import persistence
from aegida_console.db import DB
from aegida_console.server import last_actions


class LastAction(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.db = DB(Path(self.dir.name) / "c.db")

    def cmd(self, cid, status, created, result=None, kind="action"):
        self.db.x("INSERT INTO commands(id,agent_id,type,finding_id,payload,status,created,result) VALUES(?,?,?,?,?,?,?,?)",
                  (cid, "a", kind, "f", "{}", status, created, json.dumps(result) if result else None))

    def test_newest_action_wins_and_carries_its_undo(self):
        self.cmd("1", "failed", 1, {"message": "refused: gone", "result": {}})
        self.assertEqual(last_actions(self.db)[("a", "f")]["message"], "refused: gone")
        self.cmd("2", "done", 2, {"message": "action executed", "result": {"qid": "0123456789ab"}})
        self.cmd("3", "done", 3, {"message": "scan complete", "result": {}}, kind="scan")
        self.assertEqual(last_actions(self.db)[("a", "f")]["qid"], "0123456789ab")
        self.cmd("4", "sent", 4)
        r = last_actions(self.db)[("a", "f")]
        self.assertEqual((r["status"], r["qid"]), ("sent", None))

    def test_same_interpreter_different_programs_have_different_names(self):
        a, b = (persistence._emit("launchd", f"launchd:{n}", "/usr/bin/python3", "python3 x.py", "/x", "launchd", [], {"label": n})
                for n in ("com.example.web", "com.example.worker"))
        self.assertEqual(a.title, "launchd: python3 (com.example.web)")
        self.assertNotEqual(a.title, b.title)


if __name__ == "__main__":
    unittest.main()
