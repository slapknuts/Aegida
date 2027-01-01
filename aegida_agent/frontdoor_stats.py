"""Live front-door (IDS/IPS) metrics for the console's Front door tab.

Reads the Caddy access logs and the Coraza WAF audit log INCREMENTALLY: it remembers each file's
inode and offset and only parses lines added since the last call (rotation = new inode or a
shrunk file -> start that file over). Aggregates into hourly buckets kept for 24 hours.

Nothing here changes the system; it only reads /var/log/caddy, /etc/frontdoor/Caddyfile,
`systemctl is-active` and each sidecar's `tailscale serve status --json`.
"""
from __future__ import annotations

import json
import re
import shutil
import time
from collections import Counter, defaultdict, deque
from datetime import datetime
from pathlib import Path

from .util import env, run

LOGDIR = Path(env("FRONTDOOR_LOGDIR", "/var/log/caddy"))
CADDYFILE = Path(env("FRONTDOOR_CADDYFILE", "/etc/frontdoor/Caddyfile"))
SERVICE = "frontdoor-caddy"
WAF_BLOCK_RULES = {949110, 959100, 980170, 980130}
HOURS = 24
MAX_BACKFILL = 256 * 1024 * 1024   # never read more than this from one file on first sight
# The app list comes from the Caddyfile frontdoor.sh writes (one commented block per app), so no site names are
# hard-coded here:   # NAME: public https://... (Funnel in CONTAINER) -> here -> app 127.0.0.1:PORT
#                    http://:FRONT_DOOR_PORT {
_APP_BLOCK = re.compile(r"^# ([\w.-]+): public \S+ \(Funnel in ([\w.-]+)\)[^\n]*\nhttp://:(\d+) \{", re.M)
# Bait pages (frontdoor.sh decoys), one line per app:  # bait-paths NAME on|off: /path /path ...
_BAIT = re.compile(r"^# bait-paths ([\w.-]+) (on|off): (.*)$", re.M)
_PUBLIC = re.compile(r"^# ([\w.-]+): public https://([\w-]+)\.", re.M)
BAIT_SERVICE = "aegida-decoys"
BAIT_REPLAY = "canary_token_replay"      # Chicane's name for a fake secret that came back


# OWASP CRS rule families, by rule id range
FAMILIES = [(930000, 930999, "LFI / path traversal"), (931000, 931999, "remote file inclusion"),
            (932000, 932999, "command injection"), (933000, 933999, "PHP injection"),
            (934000, 934999, "Node/JS injection"), (941000, 941999, "XSS"), (942000, 942999, "SQL injection"),
            (943000, 943999, "session fixation"), (944000, 944999, "Java / Log4j"),
            (913000, 913999, "scanner"), (920000, 921999, "protocol abuse"), (910000, 912999, "IP reputation / DoS"),
            (100100, 100199, "prompt injection")]      # Aegida's own rules: frontdoor/aegida-prompt-injection.conf
SQLI = "SQL injection"


def family(rid: int | None) -> str | None:
    if rid is None:
        return None
    for lo, hi, name in FAMILIES:
        if lo <= rid <= hi:
            return name
    return None


def apps_from_caddyfile(text: str) -> dict[str, tuple[str, int]]:
    """app name -> (sidecar container, front-door port)."""
    return {m.group(1): (m.group(2), int(m.group(3))) for m in _APP_BLOCK.finditer(text or "")}


def bait_from_caddyfile(text: str) -> dict[str, tuple[bool, set[str]]]:
    """app name -> (bait on?, bait paths in lower case)."""
    return {m.group(1): (m.group(2) == "on", set(m.group(3).lower().split())) for m in _BAIT.finditer(text or "")}


def _iso_seconds(v) -> float | None:
    """Chicane's log time (UTC, nanoseconds) -> seconds."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$", str(v or ""))
    if not m:
        return None
    return datetime.fromisoformat(m.group(1) + "+00:00").timestamp() + float(m.group(2) or 0)


def _hour(ts: float) -> int:
    return int(ts // 3600)


def _ts_seconds(v) -> float | None:
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    if x > 1e17:
        return x / 1e9   # nanoseconds
    if x > 1e14:
        return x / 1e6   # microseconds
    if x > 1e11:
        return x / 1e3   # milliseconds
    return x


class FrontdoorStats:
    def __init__(self, logdir: Path = LOGDIR, caddyfile: Path = CADDYFILE):
        self.logdir, self.caddyfile = logdir, caddyfile
        self.files: dict[str, tuple[int, int]] = {}            # path -> (inode, offset)
        # hour -> app -> Counter(requests, s2xx, s3xx, s4xx, s5xx, s429)
        self.req: dict[int, dict[str, Counter]] = defaultdict(lambda: defaultdict(Counter))
        self.waf: dict[int, Counter] = defaultdict(Counter)    # hour -> Counter(flagged, would_block)
        self.waf_rules: dict[int, Counter] = defaultdict(Counter)
        self.waf_ips: dict[int, Counter] = defaultdict(Counter)
        self.waf_family: dict[int, Counter] = defaultdict(Counter)    # hour -> Counter(family)
        self.waf_app_family: dict[int, Counter] = defaultdict(Counter)  # hour -> Counter((site, family))
        self.bypass: deque = deque(maxlen=50)    # SQLi flagged, not blocked, and the app answered 2xx
        self.req_ips: dict[int, Counter] = defaultdict(Counter)
        self.recent: deque = deque(maxlen=25)
        self.bait_served: dict[int, Counter] = defaultdict(Counter)   # hour -> Counter((ip, site)): got a fake page
        self.bait_asked: dict[int, Counter] = defaultdict(Counter)    # same, on sites with bait off
        self.bait_events: deque = deque(maxlen=2000)
        self.bait_reused: deque = deque(maxlen=50)
        self._bait_sessions: dict[str, tuple[float, str]] = {}        # Chicane session -> (time, visitor IP)
        self._bait_log_ts = 0.0
        self._public: dict[str, str] = {}                             # first label of the public name -> app name
        self._bait_cfg: dict[str, tuple[bool, set[str]]] = {}

    # ---------------------------------------------------------------- reading
    def apps(self) -> dict[str, tuple[str, int]]:
        try:
            return apps_from_caddyfile(self.caddyfile.read_text())
        except OSError:
            return {}

    def _new_lines(self, path: Path):
        try:
            st = path.stat()
        except OSError:
            return
        key = str(path)
        inode, off = self.files.get(key, (st.st_ino, -1))
        if inode != st.st_ino or (off >= 0 and st.st_size < off):
            off = -1                                           # rotated or truncated
        if off < 0:
            off = max(0, st.st_size - MAX_BACKFILL)
        if st.st_size == off:
            self.files[key] = (st.st_ino, off)
            return
        try:
            with open(path, "rb") as f:
                f.seek(off)
                data = f.read()
        except OSError:
            return
        end = data.rfind(b"\n")
        tail = data[end + 1:]
        # Coraza may write the newline BEFORE the next entry instead of after this one, so a trailing
        # chunk without a newline can still be a complete entry: take it if it parses as JSON.
        if tail.strip():
            try:
                json.loads(tail)
                end = len(data)
            except ValueError:
                pass                                           # genuinely partial; wait for the rest
        if end < 0:
            return
        self.files[key] = (st.st_ino, off + min(end + 1, len(data)))
        for raw in data[:end].split(b"\n"):
            line = raw.decode("utf-8", "replace").strip()
            if line.startswith("{"):
                yield line

    def update(self) -> None:
        if not self.logdir.is_dir():
            return
        try:
            text = self.caddyfile.read_text()
        except OSError:
            text = ""
        self._bait_cfg = bait_from_caddyfile(text)
        self._public = {m.group(2): m.group(1) for m in _PUBLIC.finditer(text)}
        for p in sorted(self.logdir.glob("*.log")):
            if p.name == "caddy.log":
                continue
            if p.name.startswith("coraza"):
                for line in self._new_lines(p):
                    self._waf_line(line)
            else:
                app = p.stem
                for line in self._new_lines(p):
                    self._access_line(app, line)
        if any(on for on, _ in self._bait_cfg.values()) or self.bait_events:
            self._bait_log()
        self._prune()

    def _bait_log(self) -> None:
        """Chicane's own log says when a fake secret comes back, but not from which address. The access log has the
        address; the two entries are matched by time, page and browser string."""
        since = max(self._bait_log_ts, time.time() - HOURS * 3600)
        out = run(["journalctl", "-u", BAIT_SERVICE, "-o", "cat", "--no-pager", "--since", f"@{int(since)}"], timeout=20)
        newest = self._bait_log_ts
        replays = []
        for line in out.splitlines():
            try:
                o = json.loads(line) if line.startswith("{") else {}
            except ValueError:
                continue
            ts = _iso_seconds(o.get("time"))
            sess = o.get("defense.session")
            if ts is None or not sess or ts <= self._bait_log_ts:
                continue
            path, ua = str(o.get("http.path") or "").lower(), str(o.get("http.user_agent") or "")
            near = [e for e in self.bait_events if e["path"].lower()[:128] == path and e["ua"][:128] == ua
                    and abs(e["ts"] - ts) <= 2]
            if not near and time.time() - ts < 10:
                break                                          # its access-log line isn't written yet: next minute
            newest = max(newest, ts)
            ev = min(near, key=lambda e: abs(e["ts"] - ts)) if near else None
            if ev:
                self._bait_sessions[sess] = (ts, ev["ip"])
            if o.get("defense.action") == BAIT_REPLAY:
                replays.append((ts, ev, sess, o))
        self._bait_log_ts = newest
        for ts, ev, sess, o in replays:
            giver = str(o.get("defense.canary_issuer_session_hash") or "")
            self.bait_reused.appendleft({
                "ts": ts, "ip": ev["ip"] if ev else "?", "site": ev["site"] if ev else "?",
                "path": str(o.get("http.path") or "")[:160], "from_page": str(o.get("defense.canary_origin_path") or "")[:160],
                "given_to": self._bait_sessions.get(giver, (0, "?"))[1], "same_visitor": giver == sess})

    def _access_line(self, app: str, line: str) -> None:
        try:
            o = json.loads(line)
        except ValueError:
            return
        ts = _ts_seconds(o.get("ts"))
        if ts is None:
            return
        h = _hour(ts)
        st = int(o.get("status") or 0)
        c = self.req[h][app]
        c["requests"] += 1
        if st:
            c[f"s{st // 100}xx"] += 1
        if st == 429:
            c["s429"] += 1
        r = o.get("request") or {}
        ip = r.get("client_ip") or r.get("remote_ip")
        if ip:
            self.req_ips[h][ip] += 1
        on, paths = self._bait_cfg.get(app, (False, set()))
        path = (r.get("uri") or "").split("?")[0]
        served = bool(o.get("bait"))
        if ip and (served or path.lower() in paths):
            (self.bait_served if served else self.bait_asked)[h][(ip, app)] += 1
            hd = r.get("headers") or {}
            self.bait_events.append({"ts": ts, "ip": ip, "site": app, "path": path[:160], "served": served,
                                     "page": str(o.get("bait_page") or "")[:60], "actor": str(o.get("bait_actor") or "")[:40],
                                     "ua": str((hd.get("User-Agent") or [""])[0])[:160]})

    def _waf_line(self, line: str) -> None:
        try:
            o = json.loads(line)
        except ValueError:
            return
        t = o.get("transaction") or {}
        ts = _ts_seconds(t.get("unix_timestamp")) or time.time()
        h = _hour(ts)
        ip = t.get("client_ip") or "?"
        req = t.get("request") or {}
        uri = (req.get("uri") or "")[:160]
        hdrs = req.get("headers") or {}
        host = hdrs.get("host") or hdrs.get("Host") or ""
        if isinstance(host, list):
            host = host[0] if host else ""
        blocked = bool(t.get("is_interrupted"))
        names, fams = [], set()
        for m in o.get("messages") or []:
            d = m.get("data") if isinstance(m.get("data"), dict) else {}
            # the server's Coraza leaves "message" empty and puts the rule in "error_message"
            text = " ".join(str(m.get(k) or "") for k in ("message", "error_message", "actionset"))
            rid = d.get("id")
            if rid is None:
                mm = re.search(r'\[id "(\d+)"\]', text)
                rid = mm.group(1) if mm else None
            try:
                rid = int(rid)
            except (TypeError, ValueError):
                rid = None
            if rid in WAF_BLOCK_RULES:
                blocked = True
                continue
            fam = family(rid)
            if fam:
                fams.add(fam)
            name = d.get("msg")
            if not name:
                mm = re.search(r'\[msg "([^"]*)"\]', text)
                if not mm:   # "Coraza: Warning. <rule message> [file ..."
                    mm = re.search(r'Coraza: \w+\.\s*(.*?)\s*\[file', text)
                name = mm.group(1) if mm else ""
            if name and name.strip():
                names.append(f"{name} ({rid})" if rid else name)
        if not names and not blocked:
            return   # audit entry written for its HTTP status only (no rule matched): not a WAF hit
        site = str(host).split(":")[0].split(".")[0][:60] or "?"
        if any(on and uri.split("?")[0].lower() in ps for a, (on, ps) in self._bait_cfg.items() if a in (site, self._public.get(site))):
            return   # a bait page answered this one; it is counted there
        self.waf[h]["flagged"] += 1
        if blocked:
            self.waf[h]["would_block"] += 1
        for n in names:
            self.waf_rules[h][n] += 1
        self.waf_ips[h][ip] += 1
        for fam in fams:
            self.waf_family[h][fam] += 1
            self.waf_app_family[h][(site, fam)] += 1
        resp = t.get("response") or o.get("response") or {}
        status = resp.get("status") or resp.get("http_code")
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = None
        if SQLI in fams and not blocked and status and 200 <= status < 300:
            self.bypass.appendleft({"ts": ts, "ip": ip, "site": site, "uri": uri, "status": status})
        self.recent.appendleft({"ts": ts, "ip": ip, "host": str(host).split(":")[0][:80], "uri": uri,
                                "rules": names[:3], "would_block": blocked, "types": sorted(fams)})

    def _prune(self) -> None:
        floor = _hour(time.time()) - HOURS + 1
        for d in (self.req, self.waf, self.waf_rules, self.waf_ips, self.req_ips, self.waf_family, self.waf_app_family,
                  self.bait_served, self.bait_asked):
            for h in [h for h in d if h < floor]:
                del d[h]
        for k in [k for k, (t, _) in self._bait_sessions.items() if t < floor * 3600]:
            del self._bait_sessions[k]

    # ---------------------------------------------------------------- status
    def _status(self) -> dict:
        svc = run(["systemctl", "is-active", SERVICE], timeout=10).strip() or "not installed"
        mode = None
        try:
            m = re.search(r"SecRuleEngine\s+(\w+)", self.caddyfile.read_text())
            mode = m.group(1) if m else None
        except OSError:
            pass
        limits = {}
        try:
            text = self.caddyfile.read_text()
            for name, (_, port) in apps_from_caddyfile(text).items():
                block = text.split(f"http://:{port} {{", 1)
                if len(block) == 2:
                    ev = re.findall(r"events\s+(\d+)", block[1].split("\nhttp://", 1)[0])
                    if len(ev) >= 2:
                        limits[name] = {"per_min": int(ev[0]), "writes_per_min": int(ev[1])}
        except OSError:
            pass
        apps = []
        have_docker = bool(shutil.which("docker"))
        for name, (container, port) in self.apps().items():
            cut = None
            if have_docker:
                live = run(["docker", "exec", container, "tailscale", "serve", "status", "--json"], timeout=15)
                if live.strip():
                    cut = f"127.0.0.1:{port}" in live
            apps.append({"name": name, "front_door_port": port, "cut_over": cut, **limits.get(name, {})})
        crowdsec = None
        if shutil.which("cscli"):
            raw = run(["cscli", "decisions", "list", "-o", "json"], timeout=20)
            try:
                dec = json.loads(raw) if raw.strip() and raw.strip() != "null" else []
                crowdsec = {"installed": True, "active_bans": len(dec or [])}
            except json.JSONDecodeError:
                crowdsec = {"installed": True, "active_bans": None}
        else:
            crowdsec = {"installed": False}
        return {"service": svc, "waf_mode": mode, "apps": apps, "crowdsec": crowdsec}

    def _bait_summary(self, hours: list[int]) -> dict:
        served = sum((self.bait_served.get(h, Counter()) for h in hours), Counter())
        asked = sum((self.bait_asked.get(h, Counter()) for h in hours), Counter())
        floor = hours[0] * 3600
        who: dict[str, dict] = {}
        for e in self.bait_events:
            if e["ts"] >= floor and e["served"]:
                w = who.setdefault(e["ip"], {"ip": e["ip"], "paths": [], "sites": [], "actor": "", "ua": e["ua"]})
                for k, v in (("paths", e["path"]), ("sites", e["site"])):
                    if v not in w[k] and len(w[k]) < 12:
                        w[k].append(v)
                w["actor"], w["last"] = e["actor"] or w["actor"], e["ts"]
        for (ip, _), n in served.items():
            if ip in who:
                who[ip]["n"] = who[ip].get("n", 0) + n
        return {"sites": {a: "on" if on else "off" for a, (on, _) in self._bait_cfg.items()},
                "served": sum(served.values()), "asked": sum(asked.values()),
                "served_by_hour": [sum(self.bait_served.get(h, Counter()).values()) for h in hours],
                "visitors": sorted(who.values(), key=lambda w: -w.get("n", 0))[:20],
                "asked_by_site": sum((Counter({s: n}) for (_, s), n in asked.items()), Counter()).most_common(),
                "reused": [e for e in self.bait_reused if e["ts"] >= floor],
                "recent": sorted((e for e in self.bait_events if e["ts"] >= floor and e["served"]), key=lambda e: -e["ts"])[:15]}

    # ---------------------------------------------------------------- summary
    def summary(self, with_status: bool = True, status_max_age: float = 300) -> dict:
        self.update()
        now_h = _hour(time.time())
        hours = list(range(now_h - HOURS + 1, now_h + 1))
        known = list(self.apps())
        per_app_series = {a: [self.req.get(h, {}).get(a, Counter())["requests"] for h in hours] for a in known}
        extra = sorted({a for h in self.req for a in self.req[h]} - set(known))
        for a in extra:
            per_app_series[a] = [self.req.get(h, {}).get(a, Counter())["requests"] for h in hours]
        tot: Counter = Counter()
        per_app_tot: dict[str, Counter] = defaultdict(Counter)
        for h in hours:
            for a, c in self.req.get(h, {}).items():
                tot.update(c)
                per_app_tot[a].update(c)
        waf_tot: Counter = Counter()
        rules: Counter = Counter()
        wips: Counter = Counter()
        rips: Counter = Counter()
        for h in hours:
            waf_tot.update(self.waf.get(h, Counter()))
            rules.update(self.waf_rules.get(h, Counter()))
            wips.update(self.waf_ips.get(h, Counter()))
            rips.update(self.req_ips.get(h, Counter()))
        out = {
            "generated_at": time.time(),
            "available": self.logdir.is_dir(),
            "hours": [h * 3600 for h in hours],
            "requests_by_app": per_app_series,
            "waf_flagged": [self.waf.get(h, Counter())["flagged"] for h in hours],
            "waf_would_block": [self.waf.get(h, Counter())["would_block"] for h in hours],
            "rate_limited": [sum(c["s429"] for c in self.req.get(h, {}).values()) for h in hours],
            "server_errors": [sum(c["s5xx"] for c in self.req.get(h, {}).values()) for h in hours],
            "totals": {"requests": tot["requests"], "s2xx": tot["s2xx"], "s3xx": tot["s3xx"], "s4xx": tot["s4xx"],
                       "s5xx": tot["s5xx"], "rate_limited": tot["s429"], "waf_flagged": waf_tot["flagged"],
                       "waf_would_block": waf_tot["would_block"], "unique_visitors": len(rips)},
            "per_app": {a: {"requests": c["requests"], "s4xx": c["s4xx"], "s5xx": c["s5xx"], "rate_limited": c["s429"]}
                        for a, c in per_app_tot.items()},
            "top_rules": rules.most_common(8),
            "waf_by_type": sum((self.waf_family.get(h, Counter()) for h in hours), Counter()).most_common(),
            "waf_by_site": [[s, f, n] for (s, f), n in
                            sum((self.waf_app_family.get(h, Counter()) for h in hours), Counter()).most_common(30)],
            "sqli_peak_hour": {s: max([self.waf_app_family.get(h, Counter())[(s, SQLI)] for h in hours] or [0])
                               for (s, f) in {k for h in hours for k in self.waf_app_family.get(h, {})} if f == SQLI},
            "possible_bypass": [e for e in self.bypass if e["ts"] >= hours[0] * 3600],
            "top_waf_ips": wips.most_common(8),
            "top_visitors": rips.most_common(8),
            "bait": self._bait_summary(hours),
            "recent_waf": sorted((e for e in self.recent if e["ts"] >= hours[0] * 3600), key=lambda e: -e["ts"]),
        }
        if with_status:
            cached = getattr(self, "_status_cache", None)
            if not cached or time.time() - cached[0] > status_max_age:
                cached = (time.time(), self._status())
                self._status_cache = cached
            out["status"] = cached[1]
        return out


# ---------------------------------------------------------------------------------------------- findings
SQLI_SPIKE = 20          # SQL-injection hits on one site in one hour


def findings(sm: dict) -> list:
    """Alerts from a summary: firewall not blocking, SQL-injection spikes per site, possible bypasses."""
    from .model import Finding
    out = []
    st = sm.get("status") or {}
    if st.get("waf_mode") and st["waf_mode"].lower() != "on":
        out.append(Finding("exposure", "frontdoor_waf_detect_only", "Front door firewall is only detecting, not blocking",
                           "high", "confirmed",
                           {"waf_mode": st["waf_mode"],
                            "fix": "sudo bash frontdoor/frontdoor.sh enforce   (switches Coraza back to blocking)"},
                           mitre=["T1190"]))
    for site, peak in (sm.get("sqli_peak_hour") or {}).items():
        if peak >= SQLI_SPIKE:
            out.append(Finding("exposure", f"frontdoor_sqli_spike:{site}",
                               f"SQL injection attack on {site}: {peak} attempts in one hour (blocked by the firewall)",
                               "medium", "confirmed",
                               {"site": site, "peak_per_hour": peak,
                                "fix": "Blocked already. If it continues, check the top attacking IPs in the Front door tab "
                                       "and make sure the app uses parameterized queries."},
                               mitre=["T1190"]))
    by_ip: dict = {}
    for e in sm.get("possible_bypass") or []:
        by_ip.setdefault(e["ip"], []).append(e)
    for ip, es in by_ip.items():
        out.append(Finding("exposure", f"frontdoor_sqli_bypass:{ip}",
                           f"Possible SQL injection bypass: {ip} sent SQL injection to {es[0]['site']} and got a success reply",
                           "high", "likely",
                           {"ip": ip, "samples": es[:5],
                            "fix": "The firewall flagged it but didn't block it, and the app answered 200. Check the app's "
                                   "logs for that request; switch the front door to enforce if it isn't, or raise the "
                                   "paranoia level for that site's login paths."},
                           mitre=["T1190"]))
    out += bait_findings(sm.get("bait") or {})
    return out


def bait_findings(b: dict) -> list:
    """Who took bait, and whether a fake secret came back. No real secret or page is involved in either."""
    from .collectors.auth import is_own_ip
    from .model import Finding
    out, back = [], {}
    for e in b.get("reused") or []:
        back.setdefault(e["ip"], []).append(e)
    for ip, es in back.items():
        passed_on = [e for e in es if not e["same_visitor"]]
        out.append(Finding("auth", f"bait_reused:{ip}",
                           f"{ip} tried to use a fake secret from a bait page" +
                           (f" that was given to {passed_on[0]['given_to']}" if passed_on else ""),
                           "info" if is_own_ip(ip) else "high", "likely",
                           {"ip": ip, "samples": es[:5], "own_network": is_own_ip(ip),
                            "why": "Nobody has a legitimate use for these secrets: they exist only on the bait pages. The "
                                   "address is matched from the access log by time, page and browser string.",
                            "fix": "Nothing leaked. This address is attacking you on purpose: check what else it requested "
                                   "and consider blocking it."},
                           mitre=["T1078", "T1595"]))
    for v in (b.get("visitors") or []):
        ip = v["ip"]
        if ip in back:
            continue
        own = is_own_ip(ip)
        out.append(Finding("auth", f"bait_taken:{ip}",
                           f"{ip} took bait on {', '.join(v['sites'][:3])}: read {v.get('n', 1)} fake page(s)",
                           "info" if own else "low", "confirmed",
                           {"ip": ip, "own_network": own, "paths": v["paths"], "sites": v["sites"], "client": v["ua"],
                            "why": "Bait pages sit at paths your sites don't use, so a visitor who asks for them is looking "
                                   "for leaked secrets. Everything it read is made up; nothing reached the app."},
                           mitre=["T1595.003"]))
    return out


def collect() -> list:  # pragma: no cover - live
    if not CADDYFILE.exists():
        return []
    return findings(FrontdoorStats().summary(with_status=True))

