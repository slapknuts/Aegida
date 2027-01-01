"""Keeps SQL injection out for good: no database call may build its SQL text from values.

Every .q()/.x()/.execute()/.executemany()/.executescript() call's SQL must be a plain string literal (values bound
with "?"). Building the text (f-string, +, %, .format, join) is refused unless the line, or the line above it,
carries a "# sql-safe: <why>" note explaining that only fixed text from the code is inserted.
"""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
CALLS = {"q", "x", "execute", "executemany", "executescript"}


def violations(src: str, name: str = "<src>") -> list[str]:
    lines = src.splitlines()
    out = []
    for node in ast.walk(ast.parse(src)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in CALLS and node.args):
            continue
        sql = node.args[0]
        built = isinstance(sql, (ast.JoinedStr, ast.BinOp)) or (
            isinstance(sql, ast.Call) and isinstance(sql.func, ast.Attribute) and sql.func.attr in ("format", "join"))
        if not built:
            continue
        here = lines[node.lineno - 1]
        above = lines[node.lineno - 2] if node.lineno >= 2 else ""
        if "# sql-safe:" in here or "# sql-safe:" in above:
            continue
        out.append(f"{name}:{node.lineno}: SQL built from values: {here.strip()[:100]}")
    return out


class SqlSafety(unittest.TestCase):
    def test_no_sql_built_from_values(self):
        bad = []
        for p in sorted(list((ROOT / "aegida_console").rglob("*.py")) + list((ROOT / "aegida_agent").rglob("*.py"))):
            bad += violations(p.read_text(), str(p.relative_to(ROOT)))
        self.assertEqual(bad, [], "\n" + "\n".join(bad))

    def test_guard_catches_planted_injection(self):
        planted = 'def f(db, name):\n    return db.q(f"SELECT * FROM users WHERE name=\'{name}\'")\n'
        self.assertEqual(len(violations(planted)), 1)
        self.assertEqual(len(violations('def f(db, n):\n    db.x("DELETE FROM t WHERE id=" + n)\n')), 1)
        self.assertEqual(violations('def f(db, n):\n    db.x("DELETE FROM t WHERE id=?", (n,))\n'), [])

    def test_sqlite_is_hardened(self):
        import tempfile
        from aegida_console.db import DB
        db = DB(Path(tempfile.mkdtemp()) / "c.db")
        self.assertEqual(db.con.execute("PRAGMA trusted_schema").fetchone()[0], 0)
        self.assertEqual(db.con.execute("PRAGMA cell_size_check").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
