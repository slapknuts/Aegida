"""aegida-agent CLI.

  scan        run all collectors, print a report (report first - nothing is changed)
  baseline    accept current state as normal; later scans flag what's new
  act ID      run a finding's suggested action locally (typed confirmation required)
  quarantine  list | restore QID
  enroll      connect this agent to a console (web GUI)
  run         daemon: scheduled scans + execute signed, approved commands from the console
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
import time
from pathlib import Path

from . import __version__, stig
from .actions import ActionEngine, ActionError
from .baseline import Baseline
from .client import Console, ConsoleError
from .collectors import ALL, run_all
from .model import Finding, sev_rank
from .signing import verify
from .util import SYSTEM

COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
SEV_COLOR = {"critical": "\033[1;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m",
             "info": "\033[2m"}


def _paint(s: str, code: str) -> str:
    return f"{code}{s}\033[0m" if COLOR else s


def state_dir() -> Path:
    from .util import env
    forced = env("STATE")
    if forced:
        return Path(forced)
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    if root and SYSTEM == "Linux":
        new, old = Path("/var/lib/aegida"), Path("/var/lib/sentinel")
    elif root and SYSTEM == "Darwin":
        new, old = Path("/Library/Application Support/Aegida"), Path("/Library/Application Support/Sentinel")
    else:
        new, old = Path.home() / ".aegida", Path.home() / ".sentinel"
    # before the installer has moved a pre-rename install, keep using its state (enrollment, baseline, quarantine)
    return old if not new.exists() and (old / "agent.json").exists() else new


def load_cfg(sd: Path) -> dict:
    p = sd / "agent.json"
    cfg = {"scan_interval_min": 360, "poll_seconds": 15, "auth_hours": 24,
           "ai_scan_roots": None, "web_logs": None}
    if p.exists():
        cfg.update(json.loads(p.read_text()))
    return cfg


def save_cfg(sd: Path, cfg: dict) -> None:
    sd.mkdir(parents=True, exist_ok=True)
    p = sd / "agent.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=1))
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


LIVE_KEYS = ("ai_netscan", "model_roots", "routers", "stig_hours")   # read fresh at every scan: `netscan --enable` works without a restart


def do_scan(sd: Path, cfg: dict, only=ALL, deep=False) -> tuple[list[Finding], dict]:
    try:
        disk = load_cfg(sd)
        cfg = {**cfg, **{k: disk[k] for k in LIVE_KEYS if k in disk}}
    except (OSError, ValueError):
        pass
    cfg = {**cfg, "_state_dir": str(sd)}
    findings, meta = run_all(cfg, only=only, deep=deep)
    # The "agent" collector builds (and caches) the AI inventory before the model, network and router collectors
    # run; drop that copy so the push after this scan includes their fresh results.
    from . import agent_inventory
    agent_inventory._LAST["inv"] = None
    bl = Baseline(sd / "baseline.json")
    bl.annotate(findings)
    meta.update({"host": socket.gethostname(), "os": SYSTEM, "agent_version": __version__,
                 "baseline_exists": bl.exists, "categories": list(only),
                 "euid": os.geteuid() if hasattr(os, "geteuid") else None})
    if "stig" in only:
        meta["stig"] = stig.status(sd, cfg)
    sd.mkdir(parents=True, exist_ok=True)
    (sd / "last_scan.json").write_text(json.dumps(
        {"meta": meta, "findings": [f.to_dict() for f in findings]}, indent=1, default=str))
    return findings, meta


def render(findings: list[dict], meta: dict, min_sev: str = "low", show_all: bool = False) -> str:
    def c(s, code):
        return f"{code}{s}\033[0m" if COLOR else s
    lines = [f"== Aegida report: {meta.get('host')} ({meta.get('os')}) "
             f"{time.strftime('%F %T', time.localtime(meta.get('finished', time.time())))} =="]
    if meta.get("euid") not in (0, None):
        lines.append("   note: not running as root - some persistence/process/socket data is limited")
    if not meta.get("baseline_exists"):
        lines.append("   note: no baseline yet - run `aegida-agent baseline` after reviewing, so later "
                     "scans highlight only what's new")
    for name, m in meta.get("collectors", {}).items():
        if not m.get("ok"):
            lines.append(f"   collector {name} FAILED: {m.get('error')}")
    shown = [f for f in findings if sev_rank(f["severity"]) >= sev_rank(min_sev)
             and (show_all or f.get("new_since_baseline") in (None, True) or sev_rank(f["severity"]) >= 3)]
    shown.sort(key=lambda f: (-sev_rank(f["severity"]), f["category"], f["title"]))
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    lines.append("   totals: " + ", ".join(f"{k}={counts.get(k, 0)}" for k in ("critical", "high", "medium", "low", "info")))
    lines.append("")
    for f in shown:
        tag = " [VERIFY]" if f["confidence"] == "heuristic" else ""
        new = " NEW" if f.get("new_since_baseline") else ""
        sev_label = c(f"{f['severity'].upper():<8}", SEV_COLOR[f["severity"]])
        lines.append(f"{sev_label} {f['id']} "
                     f"[{f['category']}]{new} {f['title']}{tag}")
        ev = f.get("evidence", {})
        for k in ("reasons", "traits"):
            if ev.get(k):
                lines.append(f"           why: {'; '.join(ev[k])}")
        plan = ev.get("fix_plan")
        if plan:
            for st in plan.get("steps", [])[:6]:
                lines.append(f"           plan: {st}")
            if len(plan.get("steps", [])) > 6:
                lines.append(f"           plan: ... {len(plan['steps']) - 6} more")
        for k in ("path", "cmdline", "source", "remote", "snippets", "fix"):
            if ev.get(k):
                v = ev[k] if not isinstance(ev[k], list) else " | ".join(map(str, ev[k][:2]))
                lines.append(f"           {k}: {str(v)[:220]}")
        if f.get("action"):
            lines.append(f"           action available: {f['action']['type']}  "
                         f"(aegida-agent act {f['id']})")
    if not shown:
        lines.append("   nothing at or above the selected severity" +
                     (" that is new since baseline" if meta.get("baseline_exists") and not show_all else ""))
    return "\n".join(lines)


def confirm(prompt: str, word: str) -> bool:
    if not sys.stdin.isatty():
        print("refusing: confirmation needs an interactive terminal", file=sys.stderr)
        return False
    ans = input(f"{prompt}\nType {word} to proceed: ").strip()
    return ans == word


# ----------------------------------------------------------------------- daemon
class Daemon:
    def __init__(self, sd: Path, cfg: dict):
        self.sd, self.cfg = sd, cfg
        self.engine = ActionEngine(sd)
        self.console = Console(cfg["console_url"], cfg["token"], cfg.get("fingerprint"))
        self.spool = sd / "spool"
        self.spool.mkdir(exist_ok=True)
        self.done_ids_path = sd / "executed_commands.json"
        self.done_ids = set(json.loads(self.done_ids_path.read_text())) if self.done_ids_path.exists() else set()

    def _mark_done(self, cid: str):
        self.done_ids.add(cid)
        self.done_ids_path.write_text(json.dumps(sorted(self.done_ids)[-5000:]))

    def report(self, findings, meta):
        body = {"meta": meta, "findings": [f.to_dict() if isinstance(f, Finding) else f for f in findings],
                "quarantine": self.engine.list_quarantine(), "fixes": self.engine.list_fixes()}
        try:
            self.flush_spool()
            self.console.call("POST", "/api/agent/report", body)
        except ConsoleError as e:
            p = self.spool / f"{int(time.time())}.json"
            p.write_text(json.dumps(body, default=str))
            print(f"[spool] console unavailable, saved report to {p.name}: {e}", file=sys.stderr)

    def flush_spool(self):
        for p in sorted(self.spool.glob("*.json")):
            self.console.call("POST", "/api/agent/report", json.loads(p.read_text()))
            p.unlink()

    def _rescan(self):
        """After a change: show its effect. The change is already made, so a scan problem mustn't report it as failed."""
        try:
            self.report(*do_scan(self.sd, self.cfg))
        except Exception as e:
            print(f"scan after the change failed: {type(e).__name__}: {e}", file=sys.stderr)

    def handle(self, cmd: dict) -> tuple[bool, str, dict]:
        payload, sig = cmd.get("payload", {}), cmd.get("sig", "")
        ok, why = verify(self.cfg["sign_key"], payload, sig)
        if not ok:
            return False, f"rejected: {why}", {}
        if payload.get("agent_id") != self.cfg["agent_id"]:
            return False, "rejected: command for a different agent", {}
        if payload["command_id"] in self.done_ids:
            return False, "rejected: replayed command", {}
        self._mark_done(payload["command_id"])
        t = payload["type"]
        try:
            if t in ("scan", "deep_scan"):
                f, m = do_scan(self.sd, self.cfg, deep=(t == "deep_scan"))
                self.report(f, m)
                return True, f"scan complete: {len(f)} findings", {}
            if t == "stig_scan":
                if not stig.profile():
                    return False, f"no STIG content for {stig.system_name()}", {}
                stig.SCAN_NOW.set()
                return True, "STIG scan started; results arrive when it's done, usually within a few minutes", {}
            if t == "rebaseline":
                f, m = do_scan(self.sd, self.cfg)
                Baseline(self.sd / "baseline.json").rebuild(f)
                f, m = do_scan(self.sd, self.cfg)
                self.report(f, m)
                return True, "baseline rebuilt", {}
            if t == "action":
                res = self.engine.execute(payload["action"])
                self._rescan()
                msg = "action executed"
                if payload["action"].get("type") == "apply_fix":
                    msg = "fix applied and verified" if res.get("verified") else \
                          f"fix applied; {res.get('verify_note', 'not verified')}"
                    res = {k: v for k, v in res.items() if k != "output_tail"}
                return True, msg, res
            if t == "restore":
                res = self.engine.restore(payload["qid"])
                self._rescan()
                return True, "restored", res
            if t == "router_known":
                import ipaddress
                ip, mac = str(payload.get("router_ip", "")), str(payload.get("mac", "")).lower()
                if not ipaddress.ip_address(ip).is_private or not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
                    return False, "refused: bad router or device address", {}
                disk = load_cfg(self.sd)
                known = disk.setdefault("routers", {}).setdefault("known", {})
                macs = set(known.get(ip, []))
                (macs.add if payload.get("known", True) else macs.discard)(mac)
                known[ip] = sorted(macs)
                save_cfg(self.sd, disk)
                self.cfg.setdefault("routers", {})["known"] = known
                return True, f"{mac} marked {'known' if payload.get('known', True) else 'unknown'}", {}
            if t == "revert_fix":
                res = self.engine.revert_fix(payload["rid"])
                self._rescan()
                return True, f"reverted: {res.get('title')}", {"rid": res["rid"], "fix_id": res["fix_id"]}
            return False, f"unknown command {t}", {}
        except ActionError as e:
            return False, f"refused: {e}", {}
        except Exception as e:
            return False, f"error: {type(e).__name__}: {e}", {}

    def push_frontdoor(self):
        """Every minute: send live front-door metrics, if this host runs the front door."""
        from .frontdoor_stats import CADDYFILE, LOGDIR, FrontdoorStats
        if not (CADDYFILE.exists() or LOGDIR.is_dir()):
            return
        if not hasattr(self, "fd_stats"):
            self.fd_stats = FrontdoorStats()
        try:
            self.console.call("POST", "/api/agent/frontdoor", self.fd_stats.summary())
        except ConsoleError as e:
            print(f"[frontdoor] {e}", file=sys.stderr, flush=True)
        except Exception as e:  # metrics must never take the agent down
            print(f"[frontdoor] stats error: {type(e).__name__}: {e}", file=sys.stderr, flush=True)

    def push_ai_inventory(self):
        """Every 5 minutes: AI agents, their connections, memory/context and posture (no secret values)."""
        from . import agent_inventory
        try:
            inv = agent_inventory.inventory(max_age=240)
            self.console.call("POST", "/api/agent/ai-inventory", inv)
        except ConsoleError as e:
            print(f"[agents] {e}", file=sys.stderr, flush=True)
        except Exception as e:  # inventory must never take the agent down
            print(f"[agents] inventory error: {type(e).__name__}: {e}", file=sys.stderr, flush=True)

    def loop(self):
        last_scan = 0.0
        last_fd = 0.0
        last_inv = 0.0
        interval = self.cfg["scan_interval_min"] * 60
        print(f"aegida-agent {__version__} running; console {self.cfg['console_url']}", flush=True)
        if self.cfg.get("shell_monitor", True):
            import threading
            from . import shell_monitor
            iv = float(self.cfg.get("shell_interval", 5))
            threading.Thread(target=shell_monitor.run_forever, args=(self.console, self.sd, iv),
                             name="shell-monitor", daemon=True).start()
            print(f"shell monitor: sampling every {iv:g}s", flush=True)
        import threading
        stig_done = threading.Event()
        threading.Thread(target=stig.run_forever, args=(self.sd, self.cfg, stig_done.set), name="stig", daemon=True).start()
        while True:
            if time.time() - last_scan >= interval or stig_done.is_set():
                stig_done.clear()
                f, m = do_scan(self.sd, self.cfg)
                self.report(f, m)
                last_scan = time.time()
            if time.time() - last_fd >= 60:
                self.push_frontdoor()
                last_fd = time.time()
            if time.time() - last_inv >= 300:
                self.push_ai_inventory()
                last_inv = time.time()
            try:
                resp = self.console.call("GET", "/api/agent/poll")
                for cmd in resp.get("commands", []):
                    ok, msg, res = self.handle(cmd)
                    if cmd.get("payload", {}).get("type") in ("scan", "deep_scan", "rebaseline"):
                        last_scan = time.time()
                    print(f"[cmd] {cmd.get('payload', {}).get('type')}: {msg}", flush=True)
                    self.console.call("POST", "/api/agent/result",
                                      {"command_id": cmd.get("payload", {}).get("command_id"),
                                       "ok": ok, "message": msg, "result": res})
            except ConsoleError as e:
                print(f"[poll] {e}", file=sys.stderr, flush=True)
            time.sleep(self.cfg["poll_seconds"])


def _router_login(sd: Path, cfg: dict, args) -> int:
    """--login / --logout / --logins. The password is typed here, hidden, and never printed or logged."""
    import getpass
    from . import netgear_soap, openwrt_ubus, router_creds
    from . import routers as rt
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("run with sudo: logins are stored in the agent's root-only state folder", file=sys.stderr)
        return 1
    try:
        if args.logins:
            ips = router_creds.stored(sd)
            print("\n".join(f"  {ip}" for ip in ips) if ips else "no router logins stored")
            return 0
        if args.logout:
            gone = router_creds.delete(sd, args.logout)
            print(f"login for {args.logout} deleted" if gone else f"no login stored for {args.logout}")
            return 0
        ip = args.login
        router_creds._ip(ip)
        probe = rt.probe(ip) or {}
        kind = "openwrt" if probe.get("os") == "OpenWrt" else ("netgear" if probe.get("vendor") == "Netgear" else None)
        if not kind:
            ans = input(f"{ip}: is this a Netgear router on stock firmware (n) or OpenWrt (o)? [n/o] ").strip().lower()
            kind = {"n": "netgear", "o": "openwrt"}.get(ans[:1])
            if not kind:
                print("cancelled")
                return 1
        default_user = "root" if kind == "openwrt" else "admin"
        print(f"{ip}: {'OpenWrt' if kind == 'openwrt' else 'Netgear'}. The login stays on this machine, encrypted.")
        user = input(f"username [{default_user}]: ").strip() or default_user
        pw = getpass.getpass("password (hidden): ")
        if not pw:
            print("cancelled: no password")
            return 1
        cls = openwrt_ubus.OpenWrt if kind == "openwrt" else netgear_soap.Netgear
        cl = cls(ip, user, pw)
        print("checking the login with the router…")
        try:
            cl.login()
        except (netgear_soap.NetgearError, openwrt_ubus.OpenWrtError) as e:
            print(f"not saved: {router_creds.scrub(e, pw)}", file=sys.stderr)
            return 1
        key = router_creds.save(sd, ip, user, pw, kind)
        if cl.cert:
            router_creds.set_pin(sd, ip, cl.cert)
        del pw
        print(f"saved, encrypted with {'this machine + its TPM chip' if key == 'host+tpm2' else 'this machine’s key'}. "
              f"Certificate pinned ({(cl.cert or '')[:16]}…).")
        print("The agent signs in at its next full scan; run `sudo aegida-agent routers` to see what it reads now.")
        return 0
    except router_creds.CredError as e:
        print(str(e), file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\ncancelled")
        return 1


def _stig(sd: Path, cfg: dict, args) -> int:
    if args.op in ("on", "off"):
        cfg["stig_hours"] = 24 if args.op == "on" else 0
        save_cfg(sd, cfg)
        print("STIG scan: every 24 hours" if args.op == "on" else "automatic STIG scans are off")
        print("restart the agent for this to take effect")
        return 0
    if args.op == "scan":
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            print("run with sudo: most checks read settings only an administrator can", file=sys.stderr)
            return 1
        print("scanning (read-only); this can take several minutes…", file=sys.stderr)
        stig.scan(sd)
    st = stig.status(sd, cfg)
    found = [f.to_dict() for f in stig.collect(sd)]
    if args.json:
        print(json.dumps({"status": st, "failed": found}, indent=1))
        return 0
    if not st["supported"]:
        print(f"no STIG content for {st['system']}")
        return 0
    print(f"{st['label']} on {st['system']}\n{st['source']}")
    for k, pre in (("error", "last scan failed: "), ("install", "needed first: ")):
        if st.get(k):
            print(pre + st[k])
    if st["at"]:
        print(time.strftime("scanned %F %T: ", time.localtime(st["at"])) + ", ".join(f"{k} {v}" for k, v in sorted(st["counts"].items())))
    for f in sorted(found, key=lambda f: (-sev_rank(f["severity"]), f["title"])):
        print(f"  {f['id']}  {f['severity']:<6} {'can apply' if f['action'] else 'by hand  '}  {f['title']}")
    if any(f["action"] for f in found):
        print("Apply one from the console's STIG tab, or: sudo aegida-agent scan, then sudo aegida-agent act <id>")
    return 0


# ----------------------------------------------------------------------- main
def _main(argv=None):
    ap = argparse.ArgumentParser(prog="aegida-agent", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--deep", action="store_true")
    s.add_argument("--only", default=",".join(ALL), help=f"comma list from {','.join(ALL)}")
    s.add_argument("--json", action="store_true")
    s.add_argument("--min", default="low", choices=["info", "low", "medium", "high", "critical"])
    s.add_argument("--all", action="store_true", help="show items already in the baseline too")
    sub.add_parser("baseline")
    a = sub.add_parser("act")
    a.add_argument("finding_id")
    q = sub.add_parser("quarantine")
    q.add_argument("op", choices=["list", "restore"])
    q.add_argument("qid", nargs="?")
    fx = sub.add_parser("fix", help="list or revert applied vulnerability fixes")
    fx.add_argument("op", choices=["list", "revert"])
    fx.add_argument("rid", nargs="?")
    e = sub.add_parser("enroll")
    e.add_argument("--console", required=True)
    e.add_argument("--code", required=True)
    e.add_argument("--fingerprint", default=None)
    e.add_argument("--start", action="store_true", help="start the installed agent service after enrolling")
    ag = sub.add_parser("agents", help="AI agents on this machine: connections, memory/context, posture")
    ag.add_argument("--json", action="store_true", help="full inventory as JSON (no secret values)")
    ro = sub.add_parser("routers", help="routers on this LAN, watch-only (off until --enable; turn on for one host)")
    rg = ro.add_mutually_exclusive_group()
    rg.add_argument("--enable", action="store_true", help="check routers in every full scan")
    rg.add_argument("--disable", action="store_true")
    rg.add_argument("--add", metavar="IP", help="also check this address (e.g. a router in access-point mode)")
    rg.add_argument("--login", metavar="IP", help="store this router's admin login (asked for, hidden; kept encrypted on this machine)")
    rg.add_argument("--logout", metavar="IP", help="delete the stored login for this router")
    rg.add_argument("--logins", action="store_true", help="list routers with a stored login")
    ro.add_argument("--json", action="store_true")
    sh = sub.add_parser("shells", help="every running shell: origin (SSH, terminal, tmux...) and persistence")
    sh.add_argument("--json", action="store_true")
    mo = sub.add_parser("models", help="model files on disk (GGUF, safetensors, PyTorch/pickle...) and unsafe ones")
    mo.add_argument("--json", action="store_true")
    mo.add_argument("--deep", action="store_true", help="also hash every model file (slow for big models)")
    mo.add_argument("--root", action="append", default=[], help="scan only this folder (repeatable)")
    ns = sub.add_parser("netscan", help="AI services on this host's own networks (off until --enable)")
    g = ns.add_mutually_exclusive_group()
    g.add_argument("--dry-run", action="store_true", help="list the targets and ports; probe nothing")
    g.add_argument("--enable", action="store_true", help="turn on network discovery in every full scan")
    g.add_argument("--disable", action="store_true", help="turn it off again")
    ns.add_argument("--json", action="store_true")
    sg = sub.add_parser("stig", help="STIG compliance: results of the last scan, or scan now (changes nothing)")
    sg.add_argument("op", nargs="?", choices=["show", "scan", "on", "off"], default="show")
    sg.add_argument("--json", action="store_true")
    sub.add_parser("run")
    args = ap.parse_args(argv)

    sd = state_dir()
    cfg = load_cfg(sd)

    if args.cmd == "scan":
        only = tuple(x for x in args.only.split(",") if x in ALL)
        findings, meta = do_scan(sd, cfg, only=only, deep=args.deep)
        dicts = [f.to_dict() for f in findings]
        if args.json:
            print(json.dumps({"meta": meta, "findings": dicts}, indent=1, default=str))
        else:
            print(render(dicts, meta, args.min, args.all))
        return 0

    if args.cmd == "baseline":
        findings, meta = do_scan(sd, cfg)
        print(render([f.to_dict() for f in findings], meta, "medium", True))
        print(f"\n{len(findings)} items will be recorded as normal for this host.")
        if not confirm("Anything above that you don't recognize should be investigated first.", "BASELINE"):
            print("baseline not changed")
            return 1
        Baseline(sd / "baseline.json").rebuild(findings)
        print(f"baseline written: {sd / 'baseline.json'}")
        return 0

    if args.cmd == "stig":
        return _stig(sd, cfg, args)

    if args.cmd == "act":
        last = json.loads((sd / "last_scan.json").read_text())
        f = next((x for x in last["findings"] if x["id"] == args.finding_id), None)
        if not f or not f.get("action"):
            print("no such finding with an action in the last scan", file=sys.stderr)
            return 1
        act = f["action"]
        print(f"Finding : {f['title']}\nAction  : {act['type']}\nTarget  : {act['target']}")
        plan = f.get("evidence", {}).get("fix_plan")
        if plan:
            print("Plan    :")
            for st in plan.get("steps", []):
                print(f"   - {st}")
            for n in plan.get("notes", []):
                print(f"   ! {n}")
            if plan.get("script"):
                print("Script  :\n" + "\n".join("   | " + ln for ln in plan["script"].splitlines()))
        if act.get("expect_sha256"):
            print(f"Requires: file still hashes to {act['expect_sha256']}")
        if act["type"] == "apply_fix":
            rev = (act.get("extra") or {}).get("reversible")
            print("Reversible: " + ("yes (aegida-agent fix revert <id>)" if rev else "NO"))
        else:
            print("Reversible: " + ("yes (aegida-agent quarantine restore)" if act["type"] != "kill_process"
                                    else "no - the process is terminated"))
        if not confirm("", act["type"].upper()):
            print("cancelled")
            return 1
        try:
            print(json.dumps(ActionEngine(sd).execute(act), indent=1, default=str))
        except ActionError as ex:
            print(f"refused: {ex}", file=sys.stderr)
            return 2
        return 0

    if args.cmd == "quarantine":
        eng = ActionEngine(sd)
        if args.op == "list":
            for m in eng.list_quarantine():
                print(f"{m['qid']}  {time.strftime('%F %T', time.localtime(m['quarantined_at']))}  {m['original_path']}")
            return 0
        if not args.qid:
            print("restore needs a QID", file=sys.stderr)
            return 1
        if not confirm(f"Restore {args.qid} to its original location?", "RESTORE"):
            return 1
        print(json.dumps(eng.restore(args.qid), indent=1))
        return 0

    if args.cmd == "fix":
        eng = ActionEngine(sd)
        if args.op == "list":
            rows = eng.list_fixes()
            for r in rows:
                print(f"{r['rid']}  {time.strftime('%F %T', time.localtime(r['applied_at']))}  "
                      f"{'revertible' if r.get('reversible') else 'permanent '}  {r['title']}")
            if not rows:
                print("no applied fixes")
            return 0
        if not args.rid:
            print("revert needs a fix id (see `aegida-agent fix list`)", file=sys.stderr)
            return 1
        if not confirm(f"Revert fix {args.rid}?", "REVERT"):
            return 1
        try:
            r = eng.revert_fix(args.rid)
        except ActionError as ex:
            print(f"refused: {ex}", file=sys.stderr)
            return 2
        print(f"reverted: {r['title']}")
        return 0

    if args.cmd == "enroll":
        c = Console(args.console, None, args.fingerprint)
        r = c.call("POST", "/api/agent/enroll", {"code": args.code, "hostname": socket.gethostname(),
                                                  "os": SYSTEM, "version": __version__})
        cfg.update({"console_url": args.console, "fingerprint": args.fingerprint,
                    "agent_id": r["agent_id"], "token": r["token"], "sign_key": r["sign_key"]})
        save_cfg(sd, cfg)
        print(f"enrolled as {r['agent_id']}; config in {sd / 'agent.json'} (mode 600)")
        if args.start:
            import subprocess
            mac_plist = "/Library/LaunchDaemons/com.aegida.agent.plist"
            if SYSTEM == "Darwin" and Path(mac_plist).exists():
                subprocess.run(["launchctl", "bootout", "system/com.aegida.agent"], capture_output=True)
                rc = subprocess.run(["launchctl", "bootstrap", "system", mac_plist]).returncode
            elif SYSTEM == "Linux" and Path("/etc/systemd/system/aegida-agent.service").exists():
                rc = subprocess.run(["systemctl", "enable", "--now", "aegida-agent"]).returncode
                subprocess.run(["systemctl", "restart", "aegida-agent"])
            else:
                print("no installed service found; run `aegida-agent run` yourself", file=sys.stderr)
                return 1
            print("agent service started" if rc == 0 else "could not start the service; check its log",
                  file=sys.stderr if rc else sys.stdout)
        return 0

    if args.cmd == "agents":
        from . import agent_inventory as ai
        inv = ai.inventory(max_age=0)
        if args.json:
            print(json.dumps(inv, indent=1, default=str))
            return 0
        gb = lambda n: f"{(n or 0) / 1e9:.2f} GB" if (n or 0) >= 1e8 else f"{(n or 0) / 1e6:.0f} MB"
        sm = inv["summary"]
        print(f"== AI agents on {inv['host']}: {sm['agents']} found, {sm['running']} running, {sm['tools']} tools, "
              f"grades " + " ".join(f"{g}:{n}" for g, n in sm["grades"].items() if n))
        for a in inv["agents"]:
            p = a["posture"]
            m = a.get("memory") or {}
            print(f"\n[{p['grade']}] {a['name']}  ({a['kind']}, {'running' if a['running'] else 'not running'}, "
                  f"user {a.get('user') or '?'})  {p['score']}/100")
            for l in a["listens"]:
                print(f"     listens   {l['ip']}:{l['port']} ({l['scope']})")
            for pub in a["published"]:
                print(f"     published {pub['url']} ({'INTERNET' if pub['public'] else 'tailnet'}){' via ' + pub['via'] if pub.get('via') else ''}")
            for e in a["connects_to"]:
                print(f"     uses      {e['ip']}:{e['port']} {e.get('label') or ''}")
            for t in a["tools"]:
                print(f"     tool      {t['name']}: {', '.join(t['capabilities'])}{' UNPINNED' if t['pinned'] is False else ''}")
            rt = m.get("runtime") or {}
            if rt.get("rss_bytes"):
                print(f"     memory    RAM {gb(rt['rss_bytes'])}, {rt.get('processes')} process(es)")
            for mdl in ((m.get("models") or {}).get("loaded") or []):
                print(f"     model     {mdl['name']} {gb(mdl.get('size'))}, context {mdl.get('context_length') or '?'} tokens")
            for st in m.get("stores") or []:
                flag = " POISONED" if st["poisoned"] else ""
                flag += " (others can edit)" if st["other_writable"] or st["group_writable"] else " (others can read)" if st["other_readable"] and st["kind"] != "models" else ""
                print(f"     {st['kind']:<9} {st['path']}  {gb(st['bytes'])}, {st['files']} files{flag}")
            for c in p["checks"]:
                if c["status"] in ("fail", "warn"):
                    print(f"     {c['status'].upper():<5}     {c['title']}")
        return 0

    if args.cmd == "models":
        from . import model_discovery as md
        roots = [(Path(r).expanduser(), "requested") for r in args.root] or None
        res = md.scan(roots=roots, extra_roots=cfg.get("model_roots"), hash_all=args.deep)
        if args.json:
            print(json.dumps(res, indent=1, default=str))
            return 0
        st = res["stats"]
        print(f"{len(res['models'])} model files, {st['total_bytes'] / 1e9:.1f} GB, in {st['seconds']} s"
              + (f" (stopped: {st['stopped']})" if st.get("stopped") else ""))
        for m in res["models"]:
            bits = [m.get("format", "?"), f"{m['size'] / 1e9:.2f} GB"] + \
                   [str(m[k]) for k in ("params", "quant", "arch") if m.get(k)]
            flag = _paint("  UNSAFE: " + "; ".join(m["unsafe"]), SEV_COLOR["high"]) if m.get("unsafe") else ""
            print(f"  {m.get('name') or Path(m['path']).name}  [{', '.join(bits)}]  {m.get('owner', '')}{flag}")
            print(f"      {m['path']}")
        if not res["models"]:
            print("  roots searched: " + ", ".join(st["roots"]) if st["roots"] else "  no model folders found")
        return 0

    if args.cmd == "routers":
        from . import routers as rt
        if args.login or args.logout or args.logins:
            return _router_login(sd, cfg, args)
        if args.enable or args.disable or args.add:
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                print("run with sudo: this changes the agent's configuration", file=sys.stderr)
                return 1
            r = cfg.setdefault("routers", {})
            if args.add:
                import ipaddress
                try:
                    ipaddress.ip_address(args.add)
                except ValueError:
                    print(f"not an IP address: {args.add}", file=sys.stderr)
                    return 2
                r["extra"] = sorted(set(r.get("extra") or []) | {args.add})
                msg = f"will also check {args.add}"
            else:
                r["enabled"] = bool(args.enable)
                msg = f"router checks {'ON: run in every full scan' if args.enable else 'OFF'}"
            save_cfg(sd, cfg)
            print(f"{msg} ({sd / 'agent.json'}); the running agent picks it up at its next scan")
            return 0
        rt._CTX.update(cfg=cfg, sd=sd)
        res = rt.discover(cfg, sd if os.access(sd, os.W_OK) else None)
        if args.json:
            print(json.dumps(res, indent=1, default=str))
            return 0
        st = res["stats"]
        print(f"{len(res['routers'])} routers (gateway {st['gateway']}, {st['candidates']} candidates, {st['seconds']} s)")
        for r in res["routers"]:
            name = " ".join(x for x in [r.get("vendor"), r.get("model")] if x) or r.get("os") or "router"
            bits = [r["role"], r.get("os"), f"firmware {r['firmware']}" if r.get("firmware") else None,
                    f"internet {r['internet']}" if r.get("internet") else None, {True: "UPnP ON", False: "UPnP off"}.get(r.get("upnp"), "UPnP unknown"),
                    "HTTPS" if r.get("https_admin") else None, "HTTP" if r.get("http_admin") else None]
            login = "signed in" if r.get("signed_in") else (f"login failed: {r['login_error']}" if r.get("login_error") else None)
            print(f"  {r['ip']}  {name}  [{', '.join(b for b in bits if b)}]  {r.get('name') or ''}"
                  + (f"  ({login})" if login else ""))
            d = r.get("details") or {}
            if d:
                fw = d.get("firmware") or {}
                if fw:
                    print(f"      firmware {fw.get('current')}" + (f" → update {fw['latest']} available" if fw.get("update") else " (latest)"))
                for band, w in (d.get("wifi") or {}).items():
                    print(f"      Wi-Fi {band}: {w.get('mode')}{' (weak)' if w.get('weak') else ''}{'' if w.get('enabled', True) else ' (off)'}")
                if d.get("devices") is not None:
                    print(f"      {len(d['devices'])} connected devices")
                if d.get("unreadable"):
                    print(f"      not readable with this login: {', '.join(d['unreadable'])} (shown as unknown)")
            for i in r.get("issues") or []:
                print(f"      {_paint(i['severity'].upper(), SEV_COLOR.get(i['severity'], ''))}  {i['title']}")
        if not st.get("upnp_checked"):
            print("(UPnP unknown: no router answered the UPnP query; this host's firewall probably drops the replies)")
        if not cfg.get("routers", {}).get("enabled"):
            print("(router checks are off for scheduled scans: sudo aegida-agent routers --enable on one host)")
        return 0

    if args.cmd == "netscan":
        from . import ai_netscan as ns_
        if args.enable or args.disable:
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                print("run with sudo: this changes the agent's configuration", file=sys.stderr)
                return 1
            cfg.setdefault("ai_netscan", {})["enabled"] = bool(args.enable)
            save_cfg(sd, cfg)
            print(f"network discovery {'ON: runs in every full scan' if args.enable else 'OFF'} ({sd / 'agent.json'})"
                  "; the running agent picks it up at its next scan")
            return 0
        conf = ns_.config(cfg)
        hosts, notes = ns_.targets(ns_._ifaces(), ns_._peers() if conf["tailnet"] else [], conf)
        if args.dry_run:
            if args.json:
                print(json.dumps({"hosts": hosts, "ports": sorted(ns_.PORTS), "notes": notes}, indent=1))
                return 0
            print(f"would probe {len(hosts)} hosts x {len(ns_.PORTS)} ports at {conf['rate']}/s "
                  f"(network discovery is {'on' if conf['enabled'] else 'off'} for scheduled scans)")
            for n in notes:
                print(f"  note: {n}")
            by = {}
            for h in hosts:
                by.setdefault(h["scope"], []).append(h)
            for scope, hs in by.items():
                print(f"  {scope}: {len(hs)} hosts, e.g. " + ", ".join(h["name"] or h["ip"] for h in hs[:6]))
            print("  ports: " + ", ".join(f"{p} ({n})" for p, n in sorted(ns_.PORTS.items())))
            return 0
        res = ns_.scan(cfg, hosts=hosts)
        if args.json:
            print(json.dumps(res, indent=1, default=str))
            return 0
        st = res["stats"]
        print(f"{st['found']} AI services on {st['hosts']} hosts ({st['attempts']} probes, {st['seconds']} s)")
        for s in res["services"]:
            auth = _paint("NO LOGIN", SEV_COLOR["high"]) if s["auth"] == "none" else s["auth"]
            print(f"  {s['ip']}:{s['port']}  {s['product']}  [{s['scope']}, {auth}]  {s.get('name') or ''}")
            if s.get("models"):
                print(f"      models: {', '.join(s['models'][:8])}")
        return 0

    if args.cmd == "shells":
        from .shell_monitor import ShellMonitor
        rows = ShellMonitor().snapshot()
        if args.json:
            print(json.dumps(rows, indent=1, default=str))
            return 0
        rows.sort(key=lambda r: r.get("started") or 0)
        print(f"{'STARTED':<19} {'PID':>7} {'USER':<12} {'SHELL':<6} {'ORIGIN':<16} {'PERSISTENCE':<12} FROM / TTY")
        for r in rows:
            pers = r["persistence"] + (f":{r['multiplexer']}" if r.get("multiplexer") else "")
            print(f"{time.strftime('%F %T', time.localtime(r.get('started') or 0))} {r['pid']:>7} "
                  f"{(r.get('user') or '?')[:12]:<12} {r['shell'][:6]:<6} {r['origin'][:16]:<16} {pers[:12]:<12} "
                  f"{r.get('remote') or r.get('tty') or '-'}{'  !! ' + '; '.join(r['risk']) if r['risk'] else ''}")
        print(f"\n{len(rows)} sessions")
        return 0

    if args.cmd == "run":
        if "token" not in cfg:
            print("not enrolled; run `aegida-agent enroll` first", file=sys.stderr)
            return 1
        Daemon(sd, cfg).loop()
    return 0


def main(argv=None):
    """Friendly errors: one plain line instead of a Python traceback."""
    try:
        return _main(argv)
    except ConsoleError as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    except PermissionError as e:
        print(f"error: permission denied ({e.filename or e}). Run with sudo.", file=sys.stderr)
        return 4
    except FileNotFoundError as e:
        hint = " Run `aegida-agent scan` first." if "last_scan" in str(e.filename) else ""
        print(f"error: file not found: {e.filename}.{hint}", file=sys.stderr)
        return 5
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except Exception as e:  # last resort: still no traceback unless asked for
        if env("DEBUG"):
            raise
        print(f"error: {type(e).__name__}: {e}  (set AEGIDA_DEBUG=1 for details)", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
