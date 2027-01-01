"""Gated response actions. Every action is:
  - reversible where the OS allows it (quarantine = move + manifest, never delete)
  - re-validated right before it runs (file hash / process name must still match the finding,
    so a swapped file or a recycled PID can't be hit by mistake)
  - logged to the local journal

Nothing in here runs unless the caller has already verified a signed, approved command
(console path) or the user typed a confirmation (CLI path).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import time
import uuid
from pathlib import Path

import psutil

from .util import IS_LINUX, IS_MAC, IS_WIN, run, sha256_file


class ActionError(Exception):
    pass


class ActionEngine:
    def __init__(self, state_dir: Path):
        self.fdir = state_dir / "fixes"
        self.fdir.mkdir(parents=True, exist_ok=True)
        self.qdir = state_dir / "quarantine"
        self.journal = state_dir / "actions.log"
        self.qdir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.qdir, 0o700)
        except OSError:
            pass

    def _log(self, entry: dict) -> None:
        entry["ts"] = time.time()
        with open(self.journal, "a") as f:
            f.write(json.dumps(entry) + "\n")

    # ---------------------------------------------------------------- quarantine
    def quarantine_file(self, path: str, expect_sha256: str | None) -> dict:
        p = Path(path)
        if not p.is_file() or p.is_symlink():
            raise ActionError(f"{path} is not a regular file (anymore)")
        actual = sha256_file(p)
        if expect_sha256 and actual != expect_sha256:
            raise ActionError(f"hash changed since detection ({actual} != {expect_sha256}); refusing")
        st = p.stat()
        qid = uuid.uuid4().hex[:12]
        dest_dir = self.qdir / qid
        dest_dir.mkdir(mode=0o700)
        dest = dest_dir / (p.name + ".quarantined")
        manifest = {"qid": qid, "original_path": str(p), "sha256": actual, "mode": st.st_mode & 0o7777,
                    "uid": getattr(st, "st_uid", None), "gid": getattr(st, "st_gid", None),
                    "quarantined_at": time.time(), "stored_as": str(dest)}
        shutil.move(str(p), str(dest))
        os.chmod(dest, 0o000)   # can't be executed or read by accident
        (dest_dir / "manifest.json").write_text(json.dumps(manifest, indent=1))
        self._log({"action": "quarantine_file", **manifest})
        return manifest

    def list_quarantine(self) -> list[dict]:
        out = []
        for m in sorted(self.qdir.glob("*/manifest.json")):
            try:
                out.append(json.loads(m.read_text()))
            except (OSError, json.JSONDecodeError):
                pass
        return out

    def restore(self, qid: str) -> dict:
        if not re.fullmatch(r"[0-9a-f]{12}", qid):
            raise ActionError("bad quarantine id")
        d = self.qdir / qid
        manifest = json.loads((d / "manifest.json").read_text())
        src = Path(manifest["stored_as"])
        if not src.exists():
            # the state folder moved (e.g. the Sentinel -> Aegida migration): the file is still in this item's folder
            src = d / src.name
        if not src.exists():
            raise ActionError("the quarantined file is missing from the quarantine folder")
        dst = Path(manifest["original_path"])
        if dst.exists():
            raise ActionError(f"{dst} already exists; refusing to overwrite")
        dst.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(src, 0o600)
        shutil.move(str(src), str(dst))
        os.chmod(dst, manifest["mode"])
        if manifest.get("uid") is not None and hasattr(os, "chown"):
            try:
                os.chown(dst, manifest["uid"], manifest["gid"])
            except PermissionError:
                pass
        # re-enable launchd/systemd items that were disabled with the file
        if manifest.get("reload"):
            for cmd in manifest["reload"]:
                run(cmd)
        shutil.rmtree(d)
        self._log({"action": "restore", **manifest})
        return manifest

    # ---------------------------------------------------------------- persistence
    def disable_persistence(self, source: str, hint: str | None, key: str = "") -> dict:
        if hint == "launchd":
            plist = Path(source)
            label = key.split("launchd:", 1)[-1]
            domains = []
            if "/Library/LaunchDaemons" in source and not source.startswith("/Users/"):
                domains = ["system"]
            else:
                owner = plist.stat().st_uid if plist.exists() else os.getuid()
                domains = [f"gui/{owner}", f"user/{owner}"]
            for dom in domains:
                run(["launchctl", "bootout", f"{dom}/{label}"])
            m = self.quarantine_file(source, None)
            m["reload"] = [["launchctl", "bootstrap", domains[0], m["original_path"]]]
            self._rewrite_manifest(m)
            return m
        if hint == "systemd":
            unit = Path(source).name
            user_unit = "/.config/systemd/user/" in source
            if not user_unit:
                run(["systemctl", "disable", "--now", unit], timeout=60)
            m = self.quarantine_file(source, None)
            if not user_unit:
                run(["systemctl", "daemon-reload"])
            m["reload"] = [["systemctl", "daemon-reload"]] + ([] if user_unit else [["systemctl", "enable", unit]])
            self._rewrite_manifest(m)
            return m
        if hint == "cron":
            line = key.split(":", 2)[-1] if key.startswith("cron:") else ""
            p = Path(source)
            text = p.read_text()
            if line not in text:
                raise ActionError("cron line no longer present")
            backup = self.qdir / f"cron-{uuid.uuid4().hex[:8]}.bak"
            backup.write_text(text)
            p.write_text(text.replace(line, f"# disabled by aegida {time.strftime('%F')}: {line}", 1))
            self._log({"action": "disable_cron", "file": source, "line": line, "backup": str(backup)})
            return {"file": source, "backup": str(backup)}
        if hint == "run_key" and IS_WIN:
            import winreg  # type: ignore
            hive_name, sub = source.split("\\", 1)
            hive = winreg.HKEY_LOCAL_MACHINE if hive_name == "HKLM" else winreg.HKEY_CURRENT_USER
            value_name = key.rsplit("\\", 1)[-1]
            with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
                val, typ = winreg.QueryValueEx(k, value_name)
                winreg.DeleteValue(k, value_name)
            rec = {"action": "disable_run_key", "key": source, "value_name": value_name,
                   "value": val, "type": typ}
            self._log(rec)
            return rec
        raise ActionError(f"no automatic disable for '{hint}'; handle manually (evidence has the location)")

    def _rewrite_manifest(self, m: dict) -> None:
        (self.qdir / m["qid"] / "manifest.json").write_text(json.dumps(m, indent=1))

    # ---------------------------------------------------------------- process
    def kill_process(self, pid: str, expect_name: str | None) -> dict:
        try:
            proc = psutil.Process(int(pid))
        except (ValueError, psutil.NoSuchProcess):
            raise ActionError(f"pid {pid} is gone")
        name = proc.name()
        if expect_name and name != expect_name:
            raise ActionError(f"pid {pid} is now '{name}', not '{expect_name}' (PID reused); refusing")
        if proc.pid in (1, os.getpid()) or name in ("launchd", "systemd", "init", "kernel_task", "sshd"):
            raise ActionError(f"refusing to kill critical process {name}")
        exe = None
        try:
            exe = proc.exe()
        except psutil.Error:
            pass
        proc.send_signal(signal.SIGTERM if not IS_WIN else signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except psutil.TimeoutExpired:
            proc.kill()
        rec = {"action": "kill_process", "pid": int(pid), "name": name, "exe": exe}
        self._log(rec)
        return rec

    # ---------------------------------------------------------------- vulnerability fixes
    def apply_fix(self, fix_id: str, approved_params: dict) -> dict:
        from . import fixes
        fx = fixes.get(fix_id, self.fdir.parent)
        if not fx:
            raise ActionError(f"unknown fix '{fix_id}' (the console can only request catalog fixes)")
        if not fx.applicable():
            raise ActionError(f"fix '{fix_id}' doesn't apply to this OS")
        try:
            fresh = fx.plan()
        except fixes.FixError as e:
            raise ActionError(f"could not re-check before applying: {e}")
        if fresh is None:
            raise ActionError("already fixed (re-check found nothing to change)")
        if not fx.params_match(approved_params or {}, fresh["params"]):
            raise ActionError("the system changed since you approved this fix; re-scan and review the new plan. "
                              f"approved={approved_params} now={fresh['params']}")
        rid = uuid.uuid4().hex[:12]
        rec = {"rid": rid, "fix_id": fix_id, "title": fx.title, "params": fresh["params"],
               "reversible": fx.reversible, "applied_at": time.time(), "before": {}}
        try:
            fx.apply(fresh["params"], rec)
        except Exception as e:
            rollback = "nothing to roll back"
            if rec.get("before") and fx.reversible:
                try:
                    fx.revert(rec)
                    rollback = "rolled back"
                except Exception as re_:  # noqa: F841
                    rollback = f"ROLLBACK FAILED: {re_} - check manually"
            self._log({"action": "apply_fix_failed", "fix_id": fix_id, "error": str(e), "rollback": rollback})
            raise ActionError(f"fix failed: {e} ({rollback})")
        try:
            still = fx.plan()
        except Exception:
            still = None
        rec["verified"] = still is None
        if still is not None:
            rec["verify_note"] = "applied, but the re-check still sees something to change: " + \
                                 "; ".join(still.get("steps", [])[:3])
        (self.fdir / f"{rid}.json").write_text(json.dumps(rec, indent=1))
        self._log({"action": "apply_fix", **{k: v for k, v in rec.items() if k != "output_tail"}})
        return rec

    def list_fixes(self) -> list[dict]:
        out = []
        for f in sorted(self.fdir.glob("*.json")):
            try:
                r = json.loads(f.read_text())
                r.pop("output_tail", None)
                out.append(r)
            except (OSError, json.JSONDecodeError):
                pass
        return out

    def revert_fix(self, rid: str) -> dict:
        from . import fixes
        if not re.fullmatch(r"[0-9a-f]{12}", rid or ""):
            raise ActionError("bad fix record id")
        f = self.fdir / f"{rid}.json"
        if not f.exists():
            raise ActionError("no such applied fix")
        rec = json.loads(f.read_text())
        fx = fixes.get(rec["fix_id"], self.fdir.parent)
        if not fx or not rec.get("reversible"):
            raise ActionError(f"'{rec.get('title')}' can't be reverted automatically")
        try:
            fx.revert(rec)
        except fixes.FixError as e:
            raise ActionError(f"revert failed: {e}")
        done = self.fdir / "reverted"
        done.mkdir(exist_ok=True)
        rec["reverted_at"] = time.time()
        (done / f.name).write_text(json.dumps(rec, indent=1))
        f.unlink()
        self._log({"action": "revert_fix", "rid": rid, "fix_id": rec["fix_id"]})
        return rec

    # ---------------------------------------------------------------- dispatcher
    def execute(self, action: dict) -> dict:
        t = action.get("type")
        if t == "quarantine_file":
            return self.quarantine_file(action["target"], action.get("expect_sha256"))
        if t == "disable_persistence":
            return self.disable_persistence(action["target"], action.get("platform_hint"),
                                            (action.get("extra") or {}).get("key", ""))
        if t == "kill_process":
            return self.kill_process(action["target"], action.get("expect_name"))
        if t == "apply_fix":
            return self.apply_fix(action["target"], (action.get("extra") or {}).get("params", {}))
        raise ActionError(f"unknown action {t}")
