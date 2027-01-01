"""Attacker-behavior analysis from auth and web logs.

Aimed at automated / AI-driven attackers, which show up as *shape* in logs rather than as a file:
  - machine-speed bursts (many attempts, tiny gaps between them)
  - password spraying (one source, many usernames)
  - targeted guessing (attempts against usernames that really exist on this host = prior recon)
  - success after failures from the same source  <- the one that matters most
  - web scanners: hits on secrets/admin paths, traversal and injection payloads, 404 storms,
    and LLM/agent-style probes (prompt-injection strings sent to web endpoints)
"""
from __future__ import annotations

import glob
import gzip
import json
import pwd
import re
import statistics
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from .. import injection
from ..model import Finding
from ..util import IS_LINUX, IS_MAC, env, run

FAIL = re.compile(r"(Failed password|Invalid user|authentication failure|Failed publickey|"
                  r"Connection closed by authenticating user|maximum authentication attempts)"
                  r".*?(?:for (?:invalid user )?(?P<user>\S+) )?from (?P<ip>[0-9a-fA-F:.]+)")
OK = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
SYSLOG_TS = re.compile(r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})")
ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ][\d:]{8})")

WEB_SECRETS = re.compile(r"(/\.env|/\.git/|/wp-login|/wp-admin|/phpmyadmin|/\.aws/|/config\.json|"
                         r"/actuator|/server-status|/\.ssh/|/id_rsa|/etc/passwd|/\.DS_Store|"
                         r"/api/(v1/)?(chat|generate|tags|pull)\b|/v1/(chat/)?completions)", re.I)
WEB_ATTACK = re.compile(r"(\.\./|%2e%2e|<script|union(\s|%20|\+)select|\$\{jndi:|;\s*(cat|id|wget|curl)\b|"
                        r"cmd=|exec\(|/bin/sh)", re.I)
WEB_PROMPT_INJ = re.compile(r"(ignore(%20|\s|\+)+(all(%20|\s|\+)+)?previous(%20|\s|\+)+instructions|"
                            r"system(%20|\s|\+)*prompt|you(%20|\s|\+)+are(%20|\s|\+)+now|"
                            r"disregard(%20|\s|\+)+(the(%20|\s|\+)+)?above)", re.I)
ACCESS_LINE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3})')

DEFAULT_WEB_LOGS = ["/var/log/nginx/access.log", "/var/log/httpd/access_log",
                    "/var/log/apache2/access.log", "/var/log/caddy/*.log"]
WAF_RULE_BLOCK = {949110, 959100, 980170, 980130}   # CRS "anomaly score exceeded" evaluation rules
# "Matched Data: X found within ARGS:password: <value>" -> field name only; [redacted] values don't count
SECRET_IN_LOG = re.compile(r'within ARGS(?:_POST|_GET)?:([^:\s"\]]*(?:pass|pwd)[^:\s"\]]*): ?(?!\[redacted\])[^\s"\]]', re.I)


AI_UA = re.compile(r"(GPTBot|ChatGPT-User|OAI-SearchBot|ClaudeBot|Claude-User|Claude-SearchBot|anthropic-ai|PerplexityBot|"
                   r"Perplexity-User|CCBot|Google-Extended|Bytespider|Amazonbot|Applebot-Extended|cohere-ai|Diffbot|YouBot|"
                   r"meta-externalagent|AI2Bot|DuckAssistBot|MistralAI-User|Manus|browser-use|Operator)", re.I)
LIB_UA = re.compile(r"(python-requests|python-httpx|aiohttp|Go-http-client|curl/|Wget|node-fetch|axios|undici|"
                    r"HeadlessChrome|Playwright|Puppeteer|Scrapy|okhttp|Java/|libwww)", re.I)
ACCESS_FULL = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) \S+'
                         r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')


def _detail(line: str) -> dict | None:
    """ip, ts, method, path, status, ua, referer from a combined-format or Caddy JSON access line."""
    m = ACCESS_FULL.match(line)
    if m:
        req = (m["req"] or "").split()
        try:
            ts = datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S").timestamp()
        except ValueError:
            ts = 0.0
        return {"ip": m["ip"], "ts": ts, "method": req[0] if req else "?", "path": (req[1] if len(req) > 1 else "").split("?")[0],
                "status": int(m["status"]), "ua": m["ua"] or "", "ref": m["ref"] or ""}
    if line.startswith("{") and '"request"' in line:
        try:
            o = json.loads(line)
        except ValueError:
            return None
        r = o.get("request") or {}
        h = r.get("headers") or {}
        ip = r.get("client_ip") or r.get("remote_ip")
        if not ip:
            return None
        return {"ip": ip, "ts": float(o.get("ts") or 0), "method": r.get("method", "?"),
                "path": (r.get("uri") or "").split("?")[0], "status": int(o.get("status") or 0),
                "ua": (h.get("User-Agent") or [""])[0], "ref": (h.get("Referer") or [""])[0], "host": r.get("host", ""), "bait": bool(o.get("bait"))}
    return None


def classify_visitor(reqs: list[dict]) -> dict:
    """Scripted scanner vs AI crawler vs likely AI agent, from the shape of one IP's requests.
    Heuristic: an agent reads pages, then follows/derives paths that exist on *this* site, at reading pace;
    a scanner fires a fixed list of generic paths at machine speed and mostly gets 404s."""
    reqs = sorted(reqs, key=lambda r: r["ts"])
    ts = [r["ts"] for r in reqs if r["ts"]]
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    med = statistics.median(gaps) if gaps else None
    uas = defaultdict(int)
    for r in reqs:
        uas[r["ua"][:120]] += 1
    top_ua = max(uas, key=uas.get) if uas else ""
    generic = sum(1 for r in reqs if WEB_SECRETS.search(r["path"]))
    found = sorted({r["path"] for r in reqs if 200 <= r["status"] < 400 and not WEB_SECRETS.search(r["path"])
                    and not r.get("bait") and r["path"] not in ("/", "/favicon.ico", "/robots.txt", "/sitemap.xml")})
    refs = sum(1 for r in reqs if r["ref"] and r["ref"] not in ("-",))
    n = len(reqs)
    n404 = sum(1 for r in reqs if r["status"] == 404)
    signals = []
    ai_ua = AI_UA.search(" ".join(uas))
    lib_ua = LIB_UA.search(" ".join(uas))
    if ai_ua:
        signals.append(f"identifies as an AI agent/crawler ({ai_ua.group(1)})")
    if lib_ua:
        signals.append(f"automation client ({lib_ua.group(1)})")
    if med is not None and med < 0.3 and n >= 20:
        signals.append(f"machine-speed burst (median {med:.2f}s between requests)")
    elif med is not None and 0.5 <= med <= 30 and n >= 8:
        signals.append(f"reading pace (median {med:.1f}s between requests)")
    if n and refs / n >= 0.3:
        signals.append(f"follows links ({refs}/{n} requests carry a Referer)")
    if len(found) >= 5:
        signals.append(f"reached {len(found)} real pages/paths on your site")
    if n and generic / n >= 0.5:
        signals.append(f"{generic}/{n} requests from the generic secrets list")
    if ai_ua:
        kind = "ai_crawler"
    elif (med is not None and 0.5 <= med <= 30) and len(found) >= 5 and (refs / max(n, 1) >= 0.3 or lib_ua):
        kind = "likely_ai_agent"
    elif (med is not None and med < 0.3) or (n and (generic / n >= 0.5 or n404 / n >= 0.7)):
        kind = "scripted_scanner"
    else:
        kind = "unclear"
    return {"kind": kind, "requests": n, "median_gap_s": round(med, 3) if med is not None else None,
            "user_agent": top_ua, "site_paths_reached": found[:25], "generic_secret_hits": generic,
            "first": ts[0] if ts else None, "last": ts[-1] if ts else None, "signals": signals}


VISITOR_LABEL = {"ai_crawler": "AI crawler/agent (self-identified)", "likely_ai_agent": "likely AI agent",
                 "scripted_scanner": "scripted scanner", "unclear": "automated visitor"}


def _normalize(line: str) -> tuple[str, str, str] | None:
    """Return (ip, request_line, status) from a combined-format or Caddy JSON access line."""
    m = ACCESS_LINE.match(line)
    if m:
        return m["ip"], m["req"], m["status"]
    if line.startswith("{") and '"request"' in line:
        try:
            o = json.loads(line)
        except ValueError:
            return None
        r = o.get("request") or {}
        ip = r.get("client_ip") or r.get("remote_ip")
        if not ip:
            return None
        return ip, f"{r.get('method', '?')} {r.get('uri', '')} {r.get('proto', '')}", str(o.get("status", ""))
    return None


def analyze_waf(lines: list[str]) -> list[Finding]:
    """Coraza JSON audit log -> per-attacker findings (what the WAF flagged or would block)."""
    per_ip: dict[str, dict] = defaultdict(lambda: {"hits": 0, "block": 0, "rules": defaultdict(int), "uris": []})
    leaked: dict[str, int] = defaultdict(int)          # field name -> entries with a password-like value in clear
    for line in lines:
        for fld in SECRET_IN_LOG.findall(line):
            leaked[fld] += 1
        if not line.startswith("{") or '"transaction"' not in line:
            continue
        try:
            o = json.loads(line)
        except ValueError:
            continue
        t = o.get("transaction") or {}
        ip = t.get("client_ip")
        if not ip:
            continue
        uri = ((t.get("request") or {}).get("uri") or "")[:200]
        blocked = bool(t.get("is_interrupted"))
        matched = []
        for msg in o.get("messages") or []:
            data = msg.get("data") if isinstance(msg.get("data"), dict) else {}
            # the server's Coraza leaves "message" empty and puts the rule in "error_message"
            text = " ".join(str(msg.get(k) or "") for k in ("message", "error_message", "actionset"))
            # Real Coraza often leaves "data" null and puts ModSecurity-style tags in the message text:
            #   ... [id "949110"] ... [msg "Inbound Anomaly Score Exceeded (Total Score: 20)"] ...
            rid = data.get("id")
            if rid is None:
                m = re.search(r'\[id "(\d+)"\]', text)
                rid = m.group(1) if m else None
            try:
                rid = int(rid)
            except (TypeError, ValueError):
                rid = None
            if rid in WAF_RULE_BLOCK:
                blocked = True
                continue
            name = data.get("msg")
            if not name:
                m = re.search(r'\[msg "([^"]*)"\]', text) or re.search(r'Coraza: \w+\.\s*(.*?)\s*\[file', text)
                name = m.group(1) if m else ""
            if name.strip():
                matched.append(f"{name} ({rid})" if rid else name)
        if not matched and not blocked:
            continue   # logged for its HTTP status only; no rule matched
        d = per_ip[ip]
        d["hits"] += 1
        if uri and len(d["uris"]) < 5 and uri not in d["uris"]:
            d["uris"].append(uri)
        for n in matched:
            d["rules"][n] += 1
        if blocked:
            d["block"] += 1
    out = []
    if leaked:
        out.append(Finding("auth", "waf:secret_in_log",
                           "WAF audit log contains password values in clear text",
                           "high", "confirmed",
                           {"fields": dict(leaked), "log": "/var/log/caddy/coraza-audit.log*",
                            "note": "A rule matched inside a password field and Coraza logged the matched text. "
                                    "Anyone who can read the log can read the password. Change the affected "
                                    "password(s), add the field to frontdoor.sh's exclusion (rule id 1000), "
                                    "re-run 'frontdoor.sh install', then 'frontdoor.sh scrub'. "
                                    "The value itself is never copied into Aegida."},
                           mitre=["T1552.001"]))
    for ip, d in per_ip.items():
        top = sorted(d["rules"].items(), key=lambda kv: -kv[1])[:6]
        sev = "high" if d["block"] >= 5 else "medium" if d["block"] else "low"
        out.append(Finding("auth", f"waf:{ip}",
                           f"WAF flagged {d['hits']} request(s) from {ip}" +
                           (f"; {d['block']} reached the block threshold" if d["block"] else ""),
                           sev, "confirmed",
                           {"ip": ip, "requests_flagged": d["hits"], "would_block_or_blocked": d["block"],
                            "rules": [f"{n}x {r}" for r, n in top], "sample_uris": d["uris"],
                            "note": "In detection-only mode these were logged, not blocked. Check for false "
                                    "positives from your own use before switching to blocking."},
                           mitre=["T1190"]))
    return out


def _local_users() -> set[str]:
    try:
        return {p.pw_name for p in pwd.getpwall() if p.pw_uid >= 1000 or p.pw_name == "root"}
    except Exception:
        return set()


def _parse_ts(line: str, year: int) -> float | None:
    m = ISO_TS.match(line)
    if m:
        try:
            return datetime.fromisoformat(m.group("ts").replace("T", " ")).timestamp()
        except ValueError:
            return None
    m = SYSLOG_TS.match(line)
    if m:
        try:
            return datetime.strptime(f"{year} {m.group('ts')}", "%Y %b %d %H:%M:%S").timestamp()
        except ValueError:
            return None
    return None


def _auth_lines(hours: int) -> list[str]:
    if IS_LINUX:
        j = run(["journalctl", "--no-pager", "-o", "short-iso", "--since", f"-{hours}h",
                 "_COMM=sshd"], timeout=60)
        if j.strip() and "No entries" not in j[:200]:
            return j.splitlines()
        lines: list[str] = []
        for f in ("/var/log/auth.log", "/var/log/secure", "/var/log/messages"):
            p = Path(f)
            if p.exists():
                try:
                    lines += p.read_text(errors="replace").splitlines()
                except PermissionError:
                    pass
        return lines
    if IS_MAC:
        return run(["log", "show", "--style", "syslog", "--last", f"{hours}h",
                    "--predicate", 'process == "sshd"'], timeout=120).splitlines()
    return []


def analyze_auth(lines: list[str], hours: int = 24, now: float | None = None) -> list[Finding]:
    now = now or time.time()
    year = datetime.now().year
    users = _local_users()
    fails: dict[str, list[tuple[float, str]]] = defaultdict(list)
    oks: dict[str, list[tuple[float, str, str]]] = defaultdict(list)
    for line in lines:
        ts = _parse_ts(line, year) or now
        if ts < now - hours * 3600:
            continue
        m = OK.search(line)
        if m:
            oks[m["ip"]].append((ts, m["user"], m["method"]))
            continue
        m = FAIL.search(line)
        if m:
            fails[m["ip"]].append((ts, m["user"] or "?"))

    out: list[Finding] = []
    for ip, ev in fails.items():
        ev.sort()
        n = len(ev)
        names = {u for _, u in ev}
        gaps = [b[0] - a[0] for a, b in zip(ev, ev[1:]) if b[0] >= a[0]]
        med = statistics.median(gaps) if gaps else None
        real_targets = sorted(names & users)
        traits = []
        if n >= 20:
            traits.append(f"{n} failures")
        if med is not None and med < 2 and n >= 10:
            traits.append(f"machine-speed (median gap {med:.2f}s)")
        if len(names) >= 8:
            traits.append(f"spraying {len(names)} usernames")
        if real_targets and n >= 5:
            traits.append(f"targets real local accounts: {', '.join(real_targets[:5])}")
        cv = (statistics.pstdev(gaps) / statistics.mean(gaps)) if len(gaps) >= 10 and statistics.mean(gaps) > 0 else None
        if cv is not None and cv < 0.15:
            traits.append(f"metronomic timing (CV {cv:.2f}) - scripted")
        if not traits:
            continue
        sev = "medium" if real_targets else "low"
        if len(traits) >= 3:
            sev = "high" if real_targets else "medium"
        out.append(Finding("auth", f"ssh_bruteforce:{ip}", f"SSH attack from {ip}: " + "; ".join(traits),
                           sev, "confirmed",
                           {"ip": ip, "failures": n, "usernames_tried": sorted(names)[:30],
                            "real_accounts_targeted": real_targets, "median_gap_s": med,
                            "first": ev[0][0], "last": ev[-1][0], "traits": traits},
                           mitre=["T1110.001", "T1110.003"] if len(names) >= 8 else ["T1110.001"]))
    for ip, ev in oks.items():
        f = fails.get(ip, [])
        if not f:
            continue
        first_ok = min(e[0] for e in ev)
        before = [x for x in f if x[0] <= first_ok]
        if len(before) >= 5:
            out.append(Finding("auth", f"ssh_success_after_fail:{ip}",
                               f"SUCCESSFUL login from {ip} after {len(before)} failures",
                               "critical", "confirmed",
                               {"ip": ip, "failures_before": len(before),
                                "accepted": [{"user": u, "method": m, "ts": t} for t, u, m in ev][:10]},
                               mitre=["T1110", "T1078"]))
    return out


_OWN_NETS = None


def _own_nets():
    """Address ranges that are your own devices: the tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48), private LANs,
    loopback. Extra ranges can be added with AEGIDA_OWN_NETS="10.20.0.0/16,203.0.113.7/32"."""
    global _OWN_NETS
    if _OWN_NETS is None:
        import ipaddress, os
        nets = ["100.64.0.0/10", "fd7a:115c:a1e0::/48", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                "127.0.0.0/8", "::1/128", "fc00::/7"]
        nets += [n.strip() for n in env("OWN_NETS", "").split(",") if n.strip()]
        _OWN_NETS = []
        for n in nets:
            try:
                _OWN_NETS.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                pass
    return _OWN_NETS


def is_own_ip(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in _own_nets())


def analyze_web(lines: list[str]) -> list[Finding]:
    per_ip: dict[str, dict] = defaultdict(lambda: {"n": 0, "404": 0, "secrets": set(), "attacks": [],
                                                   "inj": [], "sqli": [], "sqli_why": set()})
    detail: dict[str, list] = defaultdict(list)
    for line in lines:
        dl = _detail(line)
        if dl and not dl["ip"].startswith(("127.", "::1")):
            detail[dl["ip"]].append(dl)
        norm = _normalize(line)
        if not norm:
            continue
        ip, req, status = norm
        d = per_ip[ip]
        d["n"] += 1
        if status == "404":
            d["404"] += 1
        s = WEB_SECRETS.search(req)
        if s:
            d["secrets"].add(s.group(1))
        if WEB_ATTACK.search(req) and len(d["attacks"]) < 5:
            d["attacks"].append(req[:200])
        if len(d["inj"]) < 5 and (WEB_PROMPT_INJ.search(req) or injection.prompt_injection(req.split(" ")[1] if " " in req else req)):
            d["inj"].append(req[:200])
        why = injection.sqli(req.split(" ")[1] if " " in req else req)     # the URL, not the method/protocol
        if why:
            d["sqli_why"].update(why)
            if len(d["sqli"]) < 5:
                d["sqli"].append(req[:200])
    out = []
    behavior = {ip: classify_visitor(rs) for ip, rs in detail.items() if len(rs) >= 8}
    for ip, b in behavior.items():          # AI agents get their own finding even without 404 storms or secret probes
        if b["kind"] not in ("ai_crawler", "likely_ai_agent") or is_own_ip(ip):
            continue
        sev = "medium" if b["kind"] == "likely_ai_agent" else "low"
        out.append(Finding("auth", f"web_agent:{ip}",
                           f"{VISITOR_LABEL[b['kind']][0].upper() + VISITOR_LABEL[b['kind']][1:]} from {ip}: {b['requests']} requests, "
                           f"reached {len(b['site_paths_reached'])} real paths on your sites",
                           sev, "heuristic",
                           {"ip": ip, "behavior": b,
                            "why": "Reads your pages and requests paths that exist only on your sites, at a reading pace. "
                                   "Expected for search/AI crawlers you allow; unexpected agents can map your app for an "
                                   "attack. Check the paths it reached, and robots.txt / the WAF if you want it out. [heuristic]"},
                           mitre=["T1595.003", "T1593"]))
    for ip, d in per_ip.items():
        traits = []
        if d["404"] >= 50:
            traits.append(f"{d['404']} 404s (content discovery)")
        if len(d["secrets"]) >= 2:
            traits.append(f"probed secrets/admin paths: {', '.join(sorted(d['secrets'])[:6])}")
        if d["sqli"]:
            traits.append(f"sent SQL injection payloads ({', '.join(sorted(d['sqli_why'])[:3])})")
        if d["attacks"]:
            traits.append("sent traversal/injection payloads")
        if d["inj"]:
            traits.append("sent prompt-injection strings to web endpoints (targeting an AI backend)")
        if not traits:
            continue
        sev = "high" if (d["attacks"] or d["inj"] or d["sqli"]) else "medium" if len(traits) > 1 else "low"
        verdict = VISITOR_LABEL.get((behavior.get(ip) or {}).get("kind", "unclear"))
        own = is_own_ip(ip)
        if own:      # your tailnet/LAN: usually your own testing. Kept visible (a compromised device looks the same).
            sev, verdict = "info", "your own network - likely your own testing"
        out.append(Finding("auth", f"web_scan:{ip}", f"Web attack/scan from {ip} ({verdict}): " + "; ".join(traits),
                           sev, "confirmed",
                           {"ip": ip, "own_network": own, "requests": d["n"], "404s": d["404"],
                            "secret_paths": sorted(d["secrets"]), "attack_samples": d["attacks"],
                            "prompt_injection_samples": d["inj"],
                            "sqli_samples": d["sqli"],
                            "behavior": behavior.get(ip),
                            "verdict": verdict,
                            "why": ("From your own tailnet or LAN, so most likely your own test traffic. Shown as info, "
                                    "not hidden: if you weren't testing, a device on your network is scanning. [inference]")
                                   if own else None},
                           mitre=["T1595.003", "T1190"]))
    return out


def _read_web_logs(paths: list[str]) -> list[str]:
    lines = []
    files: list[str] = []
    for pat in paths:
        files += sorted(glob.glob(pat)) if any(ch in pat for ch in "*?[") else [pat]
    for f in files:
        p = Path(f)
        if not p.is_file():
            continue
        try:
            if p.suffix == ".gz":
                with gzip.open(p, "rt", errors="replace") as fh:
                    lines += fh.read().splitlines()
            else:
                lines += p.read_text(errors="replace").splitlines()[-200000:]
        except PermissionError:
            continue
    return lines


def collect(hours: int = 24, web_logs: list[str] | None = None) -> list[Finding]:
    out = analyze_auth(_auth_lines(hours), hours)
    web = _read_web_logs(web_logs or DEFAULT_WEB_LOGS)
    out += analyze_web(web)
    out += analyze_waf(web)
    return out
