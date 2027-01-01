"""Live shell monitor: every shell on this machine, where it came from, and whether it outlives its session.

Runs inside the agent daemon on its own thread, sampling every few seconds (default 5). Each sample is a
full list of running shells; the difference from the previous sample gives `start` and `end` events with
times accurate to one interval. Events are kept in a local queue file until the console accepts them, so
shells that start and stop while the console is unreachable still show up later.

For each shell:
  origin       ssh (with the client address), mosh, local terminal, IDE, multiplexer, cron/service,
               web server / database (suspicious), network socket (reverse/bind shell), unknown
  persistence  multiplexer  inside tmux/screen/zellij/dtach/abduco: survives disconnect, can be reattached
               detached     re-parented to init/launchd with no terminal (nohup, setsid, disown)
               service      started by cron, systemd, launchd: runs without anyone logged in
               session      ends when its terminal or SSH connection closes
  interactive  has a terminal, or is a login/-i shell (not `sh -c ...` run by a program)

Only reads. Environment variables are read solely for SSH_CONNECTION/SSH_CLIENT/TMUX/STY (which session a
shell belongs to); no other variable leaves the machine. Shells shorter than one interval can be missed.
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from pathlib import Path

import psutil

from .collectors.shells import (APP_PARENTS, DB_PARENTS, SHELL_NAMES, SYSTEM_DIRS, WEB_PARENTS,
                                _is_shellish, _stdio_sockets_linux, is_loopback)
from .util import IS_LINUX, IS_MAC

MULTIPLEXERS = {"tmux": "tmux", "tmux: server": "tmux", "screen": "screen", "SCREEN": "screen", "zellij": "zellij",
                "dtach": "dtach", "abduco": "abduco", "byobu": "byobu"}
TERMINALS = {"terminal", "iterm2", "alacritty", "kitty", "wezterm-gui", "wezterm", "ghostty", "warp", "hyper",
             "tabby", "gnome-terminal-server", "gnome-terminal", "konsole", "xterm", "urxvt", "rxvt", "st",
             "terminator", "tilix", "xfce4-terminal", "lxterminal", "mate-terminal", "foot", "login"}
IDE_HINTS = ("code helper", "code - insiders", "cursor helper", "windsurf", "zed", "pycharm", "idea", "webstorm",
             "goland", "clion", "rider", "jetbrains", "electron", "claude", "nvim", "vim", "emacs")
SCHEDULERS = {"cron", "crond", "anacron", "atd", "systemd", "launchd", "init", "runit", "supervisord", "s6-supervise"}
ENV_KEYS = ("SSH_CONNECTION", "SSH_CLIENT", "TMUX", "STY", "ZELLIJ")
SOCKET_EVERY = 30          # seconds between socket-on-stdio checks
MAX_QUEUE = 5000
CHAIN_DEPTH = 12


def _lname(p: dict) -> str:
    return (p.get("name") or "").lower()


def is_ssh_session(p: dict) -> bool:
    """sshd per-connection processes ("sshd: alice@pts/0", "sshd-session: alice [priv]"), not the listener."""
    n = _lname(p)
    if n not in ("sshd", "sshd-session", "sshd-auth"):
        return False
    cmd = p.get("cmd") or ""
    return "@" in cmd or "[priv]" in cmd          # not "[net]"/"[preauth]": those are logins still in progress


def is_shell(p: dict) -> bool:
    n = _lname(p).lstrip("-")
    return n in SHELL_NAMES and n != "busybox"


def is_interactive(p: dict) -> bool:
    if p.get("tty"):
        return True
    argv = p.get("cmdline") or []
    if argv and argv[0].startswith("-"):            # login shell
        return True
    if "-c" in argv[1:3]:
        return False
    return "-i" in argv[1:] or len(argv) <= 1


def parse_ssh_env(env: dict) -> dict:
    """SSH_CONNECTION = 'client_ip client_port server_ip server_port'."""
    v = env.get("SSH_CONNECTION") or ""
    parts = v.split()
    if len(parts) == 4:
        return {"remote": f"{parts[0]}:{parts[1]}", "remote_ip": parts[0], "local_port": parts[3]}
    v = env.get("SSH_CLIENT") or ""
    parts = v.split()
    if len(parts) == 3:
        return {"remote": f"{parts[0]}:{parts[1]}", "remote_ip": parts[0], "local_port": parts[2]}
    return {}


def is_private(ip: str) -> bool:
    ip = ip.replace("::ffff:", "")
    if is_loopback(ip):
        return True
    if re.match(r"^(10\.|192\.168\.|169\.254\.|fe80:|fd|fc)", ip, re.I):
        return True
    m = re.match(r"^172\.(\d+)\.", ip)
    if m and 16 <= int(m.group(1)) <= 31:
        return True
    m = re.match(r"^100\.(\d+)\.", ip)                    # CGNAT range, used by Tailscale
    return bool(m and 64 <= int(m.group(1)) <= 127)


def classify(p: dict, chain: list[dict], env: dict, sockets: list[dict] | None) -> dict:
    """Pure: origin, persistence and risk flags for one shell. chain = ancestors, nearest first."""
    names = [_lname(a) for a in chain]
    cmds = [(a.get("cmd") or "") for a in chain]
    out = {"origin": "unknown", "via": None, "persistence": "session", "multiplexer": None, "remote": None,
           "remote_ip": None, "risk": []}
    ssh = parse_ssh_env(env)

    # persistence first: anything under a multiplexer survives the connection that started it
    for a, n, c in zip(chain, names, cmds):
        key = MULTIPLEXERS.get(n) or MULTIPLEXERS.get((c.split() or [""])[0].rsplit("/", 1)[-1])
        if key:
            out["persistence"], out["multiplexer"] = "multiplexer", key
            break
    if out["persistence"] != "multiplexer":
        if env.get("TMUX"):
            out["persistence"], out["multiplexer"] = "multiplexer", "tmux"
        elif env.get("STY"):
            out["persistence"], out["multiplexer"] = "multiplexer", "screen"
        elif env.get("ZELLIJ"):
            out["persistence"], out["multiplexer"] = "multiplexer", "zellij"

    # origin: walk up until something says where the shell came from
    for a, n, c in zip(chain, names, cmds):
        if n == "mosh-server":
            out["origin"] = "mosh"
            break
        if is_ssh_session(a) or n == "sshd":
            out["origin"] = "ssh"
            out.update({k: a.get(k) for k in ("remote", "remote_ip") if a.get(k)})
            break
        if n in WEB_PARENTS or n.startswith("php-fpm"):
            out["origin"], out["via"] = "web server", a.get("name")
            out["risk"].append("started by a web server (web shell / RCE pattern)")
            break
        if n in DB_PARENTS:
            out["origin"], out["via"] = "database", a.get("name")
            out["risk"].append("started by a database")
            break
        if n in TERMINALS or n.endswith("terminal") or n.startswith("terminal"):
            out["origin"], out["via"] = "local terminal", a.get("name")
            break
        if any(hint in n for hint in IDE_HINTS):
            out["origin"], out["via"] = "app / IDE", a.get("name")
            break
        if n in ("cron", "crond", "anacron", "atd"):
            out["origin"], out["via"] = "cron", a.get("name")
            out["persistence"] = "service" if out["persistence"] == "session" else out["persistence"]
            break
        if n in MULTIPLEXERS or (out["multiplexer"] and n.startswith(out["multiplexer"])):
            out["origin"], out["via"] = "multiplexer", out["multiplexer"]
            break
        if n in APP_PARENTS:
            out["origin"], out["via"] = "app server", a.get("name")
            break
    if out["origin"] in ("unknown", "multiplexer") and ssh:     # tmux/screen keep the env of whoever created them
        out["origin"] = "ssh"
        out["via"] = f"via {out['multiplexer']}" if out["multiplexer"] else out["via"]
    if ssh and not out["remote"]:
        out["remote"], out["remote_ip"] = ssh["remote"], ssh["remote_ip"]

    # detached / service: no terminal and parked directly under init/launchd/systemd
    top = chain[0] if chain else {}
    if out["persistence"] == "session" and not p.get("tty"):
        if p.get("ppid") == 1 or _lname(top) in ("launchd", "systemd", "init"):
            out["persistence"] = "detached" if out["origin"] in ("ssh", "mosh", "local terminal", "unknown") \
                else "service"
            if out["origin"] == "unknown":     # re-parented: who started it is no longer knowable from the tree
                out["origin"], out["via"] = "detached", f"parent is {top.get('name') or 'pid 1'}"
        elif any(n in SCHEDULERS for n in names[:2]) and out["origin"] == "unknown":
            out["persistence"], out["origin"], out["via"] = "service", "service manager", top.get("name")
        elif out["origin"] == "unknown" and any(n == "nohup" or n == "setsid" for n in names):
            out["persistence"] = "detached"

    # a shell reading from a TCP socket overrides everything: that is a reverse or bind shell
    if sockets:
        remote = [s for s in sockets if s.get("remote_ip") and not is_loopback(s["remote_ip"])]
        s = (remote or sockets)[0]
        out["origin"], out["via"] = "network socket", s.get("state")
        out["remote"] = s.get("remote") or s.get("local")
        out["remote_ip"] = s.get("remote_ip") or None
        out["risk"].append(f"input/output is a TCP socket ({s.get('state')}): reverse or bind shell")

    exe = p.get("exe") or ""
    if exe and not exe.startswith(SYSTEM_DIRS):
        out["risk"].append(f"shell binary outside system folders: {exe}")
    if out["remote_ip"] and not is_private(out["remote_ip"]) and out["origin"] in ("ssh", "mosh", "network socket"):
        out["risk"].append(f"connected from a public address {out['remote_ip']}")
    if out["persistence"] == "detached" and p.get("username") == "root":
        out["risk"].append("detached root shell (survives logout)")
    return out


# ------------------------------------------------------------------ live sampling
def _stdio_sockets_mac(procs: dict) -> dict[int, list[dict]]:
    """Sockets on descriptors 0-2 of shells and interpreters, asked of the kernel per process (libproc).
    Not lsof: run as root on macOS, lsof can hang for minutes on special mounts (seen with Xcode's DeviceFS)."""
    out: dict[int, list[dict]] = {}
    for pid, p in procs.items():
        if not _is_shellish(p):
            continue
        try:
            conns = psutil.Process(pid).net_connections(kind="inet")
        except (psutil.Error, OSError):
            continue
        for c in conns:
            if c.fd not in (0, 1, 2) or not c.laddr:
                continue
            rip = c.raddr.ip if c.raddr else ""
            out.setdefault(pid, []).append({
                "fd": c.fd, "local": f"{c.laddr.ip}:{c.laddr.port}",
                "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "", "remote_ip": rip,
                "state": c.status if c.status != psutil.CONN_NONE else ("ESTABLISHED" if rip else "LISTEN")})
    return out


class ShellMonitor:
    def __init__(self, state_dir: Path | None = None):
        self.prev: dict[str, dict] = {}
        self.queue_path = state_dir / "shell_events.json" if state_dir else None
        self.queue: list[dict] = []
        if self.queue_path and self.queue_path.exists():
            try:
                self.queue = json.loads(self.queue_path.read_text())[-MAX_QUEUE:]
            except (OSError, ValueError):
                self.queue = []
        self._sock_cache: dict[int, list[dict]] = {}
        self._sock_at = 0.0
        self._env_cache: dict[str, dict] = {}

    def _procs(self) -> dict[int, dict]:
        out = {}
        for pr in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username", "create_time", "terminal"]):
            info = dict(pr.info)
            info["cmdline"] = info.get("cmdline") or []
            info["cmd"] = " ".join(info["cmdline"])[:1000]
            info["tty"] = info.pop("terminal", None)
            out[pr.pid] = info
        return out

    def _env(self, sid: str, pid: int) -> dict:
        if sid in self._env_cache:
            return self._env_cache[sid]
        env = {}
        try:
            full = psutil.Process(pid).environ()
            env = {k: full[k][:200] for k in ENV_KEYS if k in full}
        except (psutil.Error, OSError):
            pass
        self._env_cache[sid] = env
        return env

    def _sockets(self, procs: dict) -> dict[int, list[dict]]:
        """Socket-on-stdio check on a worker thread: if lsof ever hangs, sampling carries on with the last result."""
        busy = getattr(self, "_sock_thread", None)
        if time.time() - self._sock_at >= SOCKET_EVERY and not (busy and busy.is_alive()):
            self._sock_at = time.time()

            def work():
                try:
                    self._sock_cache = _stdio_sockets_linux(procs) if IS_LINUX else _stdio_sockets_mac(procs) if IS_MAC else {}
                except Exception:
                    self._sock_cache = {}
            self._sock_thread = threading.Thread(target=work, name="shell-sockets", daemon=True)
            self._sock_thread.start()
            self._sock_thread.join(2.0)      # usually done well within this; otherwise use it next time
        return self._sock_cache

    @staticmethod
    def _ssh_remote(pid: int) -> dict:
        try:
            for c in psutil.Process(pid).net_connections(kind="tcp"):
                if c.status == psutil.CONN_ESTABLISHED and c.raddr:
                    return {"remote": f"{c.raddr.ip}:{c.raddr.port}", "remote_ip": c.raddr.ip}
        except (psutil.Error, OSError, AttributeError):
            pass
        return {}

    def snapshot(self) -> list[dict]:
        procs = self._procs()
        procs.pop(os.getpid(), None)
        socks = self._sockets(procs)
        for pid, p in procs.items():                     # client address for each SSH connection process
            if is_ssh_session(p):
                p.update(self._ssh_remote(pid))
        sessions = []
        shell_ancestors: set[int] = set()
        for pid, p in procs.items():
            if not is_shell(p):
                continue
            chain, seen, cur = [], {pid}, p.get("ppid")
            while cur and cur not in seen and len(chain) < CHAIN_DEPTH:
                seen.add(cur)
                a = procs.get(cur)
                if not a:
                    break
                chain.append(a)
                cur = a.get("ppid")
            shell_ancestors.update(a["pid"] for a in chain if is_ssh_session(a))
            sid = f"{pid}:{int((p.get('create_time') or 0) * 100)}"
            c = classify(p, chain, self._env(sid, pid), socks.get(pid))
            parent_shell = next((a for a in chain if is_shell(a)), None)
            sessions.append({
                "sid": sid, "kind": "shell", "pid": pid, "ppid": p.get("ppid"), "user": p.get("username"),
                "shell": (p.get("name") or "").lstrip("-"), "exe": p.get("exe"), "cmdline": p["cmd"][:500],
                "tty": p.get("tty"), "started": p.get("create_time"), "interactive": is_interactive(p),
                "nested": bool(parent_shell), "parent_shell": parent_shell["pid"] if parent_shell else None,
                "chain": [f"{a.get('name')}[{a.get('pid')}] {(a.get('cmd') or '')[:140]}" for a in chain[:8]],
                **c})
        # SSH connections with no shell under them: port forwards, sftp, scp, `ssh host cmd`
        for pid, p in procs.items():
            if not is_ssh_session(p) or "@" not in (p.get("cmd") or "") or pid in shell_ancestors:
                continue
            kids = [k for k in procs.values() if k.get("ppid") == pid]
            if any(is_shell(k) for k in kids):
                continue
            what = ", ".join(sorted({(k.get("name") or "?") for k in kids})) or "no child process (tunnel / forward)"
            sid = f"{pid}:{int((p.get('create_time') or 0) * 100)}"
            sessions.append({
                "sid": sid, "kind": "ssh", "pid": pid, "ppid": p.get("ppid"), "user": p.get("username"),
                "shell": "sshd", "exe": p.get("exe"), "cmdline": p["cmd"][:500], "tty": p.get("tty"),
                "started": p.get("create_time"), "interactive": False, "nested": False, "parent_shell": None,
                "chain": [f"{k.get('name')}[{k.get('pid')}] {(k.get('cmd') or '')[:140]}" for k in kids[:8]],
                "origin": "ssh", "via": what, "persistence": "session", "multiplexer": None,
                "remote": p.get("remote"), "remote_ip": p.get("remote_ip"),
                "risk": ([f"connected from a public address {p['remote_ip']}"]
                         if p.get("remote_ip") and not is_private(p["remote_ip"]) else [])})
        return sessions

    def tick(self) -> dict:
        """One sample: the full list plus start/end events since the last one (queued until delivered)."""
        now = time.time()
        cur = {s["sid"]: s for s in self.snapshot()}
        # after an agent restart every running shell looks new; the console's upsert makes that harmless,
        # and shells that ended while the agent was down are closed by the console from the full list
        for sid, s in cur.items():
            if sid not in self.prev:
                self.queue.append({"type": "start", "ts": s.get("started") or now, "session": s})
        for sid, s in self.prev.items():
            if sid not in cur:
                self.queue.append({"type": "end", "ts": now, "sid": sid, "session": s})
        self.queue = self.queue[-MAX_QUEUE:]
        self.prev = cur
        for sid in [k for k in self._env_cache if k not in cur]:
            self._env_cache.pop(sid, None)
        return {"at": now, "sessions": list(cur.values()), "events": list(self.queue)}

    def delivered(self, n: int) -> None:
        self.queue = self.queue[n:]
        self._save()

    def _save(self) -> None:
        if not self.queue_path:
            return
        try:
            tmp = self.queue_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.queue[-MAX_QUEUE:], default=str))
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.queue_path)
        except OSError:
            pass


def run_forever(console, state_dir: Path, interval: float = 5.0, stop: threading.Event | None = None) -> None:
    """Agent thread: sample, push, keep undelivered events on disk. Never raises."""
    mon = ShellMonitor(state_dir)
    stop = stop or threading.Event()
    failing = False
    while not stop.is_set():
        try:
            body = mon.tick()
            body["interval"] = interval
            sent = len(body["events"])
            body["events"] = body["events"][:1000]          # big backlog after an outage: send in chunks
            console.call("POST", "/api/agent/shells", body)
            mon.delivered(min(sent, 1000))
            if failing:
                print("[shells] console reachable again; backlog sent", file=sys.stderr, flush=True)
            failing = False
        except Exception as e:  # monitoring must never take the agent down
            mon._save()
            if not failing:
                print(f"[shells] {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            failing = True
        stop.wait(interval)
