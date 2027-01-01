"""SQLite storage for the console. One file, local, mode 600."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents(
  id TEXT PRIMARY KEY, hostname TEXT, os TEXT, version TEXT, token_hash TEXT, sign_key TEXT,
  enrolled_at REAL, last_seen REAL, last_scan REAL, last_meta TEXT, quarantine TEXT, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS findings(
  agent_id TEXT, id TEXT, category TEXT, key TEXT, title TEXT, severity TEXT, confidence TEXT,
  evidence TEXT, action TEXT, mitre TEXT, first_seen REAL, last_seen REAL, new_since_baseline INTEGER,
  status TEXT DEFAULT 'open', present INTEGER DEFAULT 1, note TEXT,
  PRIMARY KEY(agent_id, id));
CREATE TABLE IF NOT EXISTS commands(
  id TEXT PRIMARY KEY, agent_id TEXT, type TEXT, finding_id TEXT, payload TEXT, sig TEXT,
  status TEXT, created REAL, updated REAL, result TEXT, requested_by TEXT);
CREATE TABLE IF NOT EXISTS enroll_codes(code_hash TEXT PRIMARY KEY, expires REAL);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS audit(ts REAL, actor TEXT, event TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS f_sev ON findings(severity, status, present);
CREATE TABLE IF NOT EXISTS shell_sessions(
  agent_id TEXT, sid TEXT, kind TEXT, pid INTEGER, user TEXT, shell TEXT, tty TEXT, started REAL, ended REAL,
  last_seen REAL, origin TEXT, persistence TEXT, remote TEXT, interactive INTEGER, risk INTEGER, data TEXT,
  PRIMARY KEY(agent_id, sid));
CREATE INDEX IF NOT EXISTS ss_live ON shell_sessions(agent_id, ended);
CREATE INDEX IF NOT EXISTS ss_started ON shell_sessions(started);
"""
SHELL_KEEP_DAYS = 30
SHELL_FIELDS = ("kind", "pid", "ppid", "user", "shell", "exe", "cmdline", "tty", "started", "interactive", "nested",
                "parent_shell", "chain", "origin", "via", "persistence", "multiplexer", "remote", "remote_ip", "risk")


class DB:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        new = not path.exists()
        self.con = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.con.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.con.execute("PRAGMA journal_mode=WAL")
        harden(self.con)
        self.con.executescript(SCHEMA)
        # migrations for databases created by older versions
        cols = {r[1] for r in self.con.execute("PRAGMA table_info(agents)")}
        if "fixes" not in cols:
            self.con.execute("ALTER TABLE agents ADD COLUMN fixes TEXT")
        if "frontdoor" not in cols:
            self.con.execute("ALTER TABLE agents ADD COLUMN frontdoor TEXT")
            self.con.execute("ALTER TABLE agents ADD COLUMN frontdoor_at REAL")
        if "ai_inventory" not in cols:
            self.con.execute("ALTER TABLE agents ADD COLUMN ai_inventory TEXT")
            self.con.execute("ALTER TABLE agents ADD COLUMN ai_inventory_at REAL")
        if "shells_at" not in cols:
            self.con.execute("ALTER TABLE agents ADD COLUMN shells_at REAL")
            self.con.execute("ALTER TABLE agents ADD COLUMN shells_interval REAL")
        if new:
            os.chmod(path, 0o600)

    def q(self, sql: str, args: tuple = ()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.con.execute(sql, args).fetchall()]

    def x(self, sql: str, args: tuple = ()) -> None:
        with self.lock:
            self.con.execute(sql, args)

    def get_setting(self, k: str, default=None):
        r = self.q("SELECT v FROM settings WHERE k=?", (k,))
        return json.loads(r[0]["v"]) if r else default

    def set_setting(self, k: str, v) -> None:
        self.x("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
               (k, json.dumps(v)))

    def audit(self, actor: str, event: str, detail: dict | str = "") -> None:
        self.x("INSERT INTO audit VALUES(?,?,?,?)",
               (time.time(), actor, event, json.dumps(detail) if not isinstance(detail, str) else detail))

    def _upsert_shell(self, agent_id: str, s: dict, seen_at: float, ended: float | None) -> None:
        d = {k: s.get(k) for k in SHELL_FIELDS}
        d["risk"] = [str(r)[:300] for r in (d.get("risk") or [])][:10]
        d["chain"] = [str(c)[:300] for c in (d.get("chain") or [])][:12]
        for k in ("cmdline", "exe", "via", "remote"):
            if d.get(k) is not None:
                d[k] = str(d[k])[:600]
        self.con.execute(
            """INSERT INTO shell_sessions(agent_id,sid,kind,pid,user,shell,tty,started,ended,last_seen,origin,
                 persistence,remote,interactive,risk,data) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(agent_id,sid) DO UPDATE SET last_seen=MAX(shell_sessions.last_seen, excluded.last_seen),
                 origin=excluded.origin, persistence=excluded.persistence, remote=excluded.remote, tty=excluded.tty,
                 interactive=excluded.interactive, risk=excluded.risk, data=excluded.data,
                 ended=COALESCE(excluded.ended, shell_sessions.ended)""",
            (agent_id, str(s["sid"])[:40], str(d.get("kind") or "shell")[:10], int(d.get("pid") or 0),
             str(d.get("user") or "")[:64], str(d.get("shell") or "")[:32], str(d.get("tty") or "")[:40] or None,
             float(d.get("started") or seen_at), ended, seen_at, str(d.get("origin") or "unknown")[:32],
             str(d.get("persistence") or "session")[:16], d.get("remote"), int(bool(d.get("interactive"))),
             len(d["risk"]), json.dumps(d)))

    def ingest_shells(self, agent_id: str, body: dict) -> dict:
        """Live shell list + start/end events from an agent. The full list is authoritative for what's running."""
        now = time.time()
        at = min(float(body.get("at") or now), now + 60)
        sessions = [s for s in (body.get("sessions") or []) if isinstance(s, dict) and s.get("sid")][:5000]
        events = [e for e in (body.get("events") or []) if isinstance(e, dict)][:1000]
        live = {str(s["sid"])[:40] for s in sessions}
        started = ended = 0
        with self.lock:
            self.con.execute("BEGIN")
            try:
                for e in events:          # queued events first: shells that came and went between pushes
                    s = e.get("session") if isinstance(e.get("session"), dict) else {}
                    sid = str(e.get("sid") or s.get("sid") or "")[:40]
                    if not sid:
                        continue
                    ts = min(float(e.get("ts") or at), now + 60)
                    if e.get("type") == "start" and s:
                        self._upsert_shell(agent_id, s, max(ts, float(s.get("started") or ts)), None)
                        started += 1
                    elif e.get("type") == "end":
                        if s and sid not in live:
                            self._upsert_shell(agent_id, {**s, "sid": sid}, ts, ts)
                        self.con.execute("UPDATE shell_sessions SET ended=?, last_seen=MAX(last_seen, ?) "
                                         "WHERE agent_id=? AND sid=? AND ended IS NULL", (ts, ts, agent_id, sid))
                        ended += 1
                for s in sessions:
                    self._upsert_shell(agent_id, s, at, None)
                    self.con.execute("UPDATE shell_sessions SET ended=NULL WHERE agent_id=? AND sid=?",
                                     (agent_id, str(s["sid"])[:40]))
                # still open here but missing from the agent's full list: ended while the agent wasn't watching
                for r in self.con.execute("SELECT sid, last_seen FROM shell_sessions WHERE agent_id=? AND ended IS NULL",
                                          (agent_id,)).fetchall():
                    if r["sid"] not in live:
                        self.con.execute("UPDATE shell_sessions SET ended=? WHERE agent_id=? AND sid=?",
                                         (r["last_seen"], agent_id, r["sid"]))
                self.con.execute("UPDATE agents SET shells_at=?, shells_interval=? WHERE id=?",
                                 (now, float(body.get("interval") or 5), agent_id))
                self.con.execute("DELETE FROM shell_sessions WHERE ended IS NOT NULL AND ended < ?",
                                 (now - SHELL_KEEP_DAYS * 86400,))
                self.con.execute("COMMIT")
            except Exception:
                self.con.execute("ROLLBACK")
                raise
        return {"live": len(live), "events": len(events), "started": started, "ended": ended}

    def ingest(self, agent_id: str, report: dict) -> int:
        for f in report.get("findings", []) or []:
            if isinstance(f, dict):
                tag_untrusted(f)
        now = time.time()
        meta = report.get("meta", {})
        scanned_cats = set(meta.get("categories") or [])
        seen = set()
        with self.lock:
            self.con.execute("BEGIN")
            try:
                for f in report.get("findings", []):
                    seen.add(f["id"])
                    self.con.execute(
                        """INSERT INTO findings(agent_id,id,category,key,title,severity,confidence,evidence,
                             action,mitre,first_seen,last_seen,new_since_baseline,status,present)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'open',1)
                           ON CONFLICT(agent_id,id) DO UPDATE SET title=excluded.title, severity=excluded.severity,
                             confidence=excluded.confidence, evidence=excluded.evidence, action=excluded.action,
                             mitre=excluded.mitre, last_seen=excluded.last_seen,
                             new_since_baseline=excluded.new_since_baseline, present=1,
                             status=CASE
                               -- gone and now back (e.g. a reverted fix or a re-dropped file): open again
                               WHEN findings.present=0 AND findings.status IN ('resolved','actioned') THEN 'open'
                               WHEN findings.status='resolved' THEN 'open'
                               ELSE findings.status END""",
                        (agent_id, f["id"], f["category"], f["key"], f["title"], f["severity"], f["confidence"],
                         json.dumps(f.get("evidence", {})), json.dumps(f.get("action")),
                         json.dumps(f.get("mitre", [])), now, now,
                         None if f.get("new_since_baseline") is None else int(bool(f["new_since_baseline"]))))
                # items from scanned categories that disappeared -> resolved
                rows = self.con.execute("SELECT id, category FROM findings WHERE agent_id=? AND present=1",
                                        (agent_id,)).fetchall()
                for r in rows:
                    if r["id"] not in seen and r["category"] in scanned_cats:
                        self.con.execute("UPDATE findings SET present=0, status=CASE WHEN status='open' "
                                         "THEN 'resolved' ELSE status END WHERE agent_id=? AND id=?",
                                         (agent_id, r["id"]))
                self.con.execute("UPDATE agents SET last_seen=?, last_scan=?, last_meta=?, quarantine=?, fixes=? "
                                 "WHERE id=?", (now, now, json.dumps(meta), json.dumps(report.get("quarantine", [])),
                                                json.dumps(report.get("fixes", [])), agent_id))
                self.con.execute("COMMIT")
            except Exception:
                self.con.execute("ROLLBACK")
                raise
        return len(seen)


# ----------------------------------------------------------------------------------------------- hardening
def harden(con: sqlite3.Connection) -> None:
    """SQLite safety settings. Values are always bound with "?", so these are defence in depth: no SQL functions
    run from schema objects (trusted_schema=OFF), corrupt pages are caught (cell_size_check), and the
    defensive flag blocks writes that could corrupt the file (PRAGMA writable_schema and friends)."""
    con.execute("PRAGMA trusted_schema=OFF")
    con.execute("PRAGMA cell_size_check=ON")
    if hasattr(con, "setconfig") and hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):
        con.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)


def tag_untrusted(f: dict) -> None:
    """Mark a finding whose text (written by whatever Aegida observed: logs, files, tool descriptions) contains
    prompt-injection patterns or hidden characters, so the GUI warns and an AI reading the API is told it's data.
    The finding's id and fingerprint don't change; the text itself is stored unchanged (it's the evidence)."""
    from aegida_agent import injection
    ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
    hits, hidden, budget = [], [], [200]

    def walk(v, path):
        if budget[0] <= 0:
            return
        if isinstance(v, str):
            if len(v) < 12:
                return
            budget[0] -= 1
            s = v[:20000]
            r = injection.prompt_injection(s)
            if r:
                hits.append({"field": path, "reasons": r[:3]})
            _, notes = injection.sanitize_untrusted(s)
            if notes:
                hidden.append({"field": path, "note": notes[0]})
        elif isinstance(v, dict):
            for k, x in list(v.items())[:200]:
                if not str(k).startswith("_"):
                    walk(x, f"{path}.{k}")
        elif isinstance(v, list):
            for i, x in enumerate(v[:200]):
                walk(x, f"{path}[{i}]")
    walk(f.get("title"), "title")
    walk(ev, "evidence")
    if hits or hidden:
        ev = dict(ev)
        if hits:
            ev["_injection"] = hits[:10]
        if hidden:
            ev["_hidden_chars"] = hidden[:10]
        f["evidence"] = ev

