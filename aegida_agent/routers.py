"""Routers on this host's LAN, watch-only. OFF by default; turn on for ONE host per network:
`sudo aegida-agent routers --enable` (an always-on server is the natural choice: always on, same LAN).

No router passwords, no logins, no changes. What it reads, all without signing in:
  * Netgear stock firmware: /currentsetting.htm (model, firmware, internet status), served to anyone on the LAN
  * OpenWrt: the LuCI admin page's redirect (identifies OpenWrt; model needs a login, so it isn't read)
  * UPnP: one SSDP M-SEARCH on the LAN; a router that answers as an InternetGatewayDevice has UPnP on
  * the admin page itself: served over plain HTTP, HTTPS, or both

Candidates: the default gateway, addresses in "routers": {"extra": [...]}, SSDP gateway responders, and LAN
neighbours whose hardware address has a known router-maker prefix.

Layers: parse_currentsetting(), classify_page(), assess() are pure and tested; discover() is live.
Findings compare with the last scan (routers_state.json) to report a new router or a firmware change.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .model import Finding
from .util import IS_LINUX, IS_MAC, run

DEFAULTS = {"enabled": False, "extra": [], "stale_days": 180, "known": {}}
# hardware-address prefixes of router makers (a hint only: every candidate is probed)
ROUTER_OUIS = {"34:98:b5": "Netgear", "c8:9e:43": "Netgear", "a0:40:a0": "Netgear", "9c:3d:cf": "Netgear",
               "28:80:88": "Netgear", "b0:7f:b9": "Netgear", "e0:46:9a": "Netgear", "94:a6:7e": "Netgear",
               "6c:cd:d6": "Netgear", "3c:37:86": "Netgear", "80:cc:9c": "Netgear", "08:36:c9": "Netgear"}
_LAST: dict = {"res": None}
PORT_OVERRIDE: dict = {}                     # tests only: point a router address at a local fake router
_CTX: dict = {"cfg": None, "sd": None}       # set by every scan; router fixes use it to find logins


def config(cfg: dict | None) -> dict:
    c = dict(DEFAULTS)
    c.update((cfg or {}).get("routers") or {})
    c["extra"] = [str(x) for x in (c.get("extra") or [])][:16]
    c["known"] = {str(k): [str(m).lower() for m in v][:2000] for k, v in (c.get("known") or {}).items()}
    return c


# pure -----------------------------------------------------------------------------------------------------------
def parse_currentsetting(text: str) -> dict | None:
    """Netgear's /currentsetting.htm: 'Key=Value' pairs separated by CR/LF. None if it isn't one."""
    kv = {}
    for part in re.split(r"[\r\n]+", text or ""):
        k, sep, v = part.partition("=")
        if sep and re.fullmatch(r"[A-Za-z]{2,40}", k.strip()):
            kv[k.strip()] = v.strip()[:80]
    if "Model" not in kv or "Firmware" not in kv:
        return None
    return {"vendor": "Netgear", "os": "Netgear firmware", "model": kv["Model"], "firmware": kv["Firmware"],
            "internet": kv.get("InternetConnectionStatus"), "region": kv.get("Region")}


def classify_page(status: int | None, headers: dict, body: bytes) -> dict | None:
    """What an admin page reveals without a login."""
    h = {k.lower(): v for k, v in (headers or {}).items()}
    low = (body or b"")[:20000].decode("utf-8", "replace").lower()
    if "cgi-bin/luci" in low or "luci" in h.get("location", "").lower():
        return {"os": "OpenWrt"}
    if "netgear" in (low + h.get("www-authenticate", "").lower() + h.get("server", "").lower()):
        return {"vendor": "Netgear"}
    if status in (401, 403) and "basic realm" in h.get("www-authenticate", "").lower():
        return {"os": "router admin page"}
    return None


def detail_issues(r: dict, old: dict, known: list[str], now: float) -> tuple[list[dict], dict]:
    """Issues from a signed-in router's details. Returns (issues, devices_state {mac: first_seen})."""
    d = r.get("details") or {}
    issues: list[dict] = []
    netgear = d.get("kind") == "netgear"
    fw = d.get("firmware") or {}
    if fw.get("update"):
        issues.append({"id": "firmware_update", "severity": "medium",
                       "title": f"Firmware update available: {fw.get('current')} → {fw.get('latest')}",
                       "fix": "Use the Firmware update fix in Aegida (you approve it; it can't be undone), "
                              "or the router's admin page.", "notes": fw.get("notes", "")[:600]})
    if fw.get("new_series"):
        issues.append({"id": "firmware_new_series", "severity": "low",
                       "title": f"A newer OpenWrt series is out ({fw['new_series']})",
                       "fix": "Major upgrades can change settings formats: read the release notes and upgrade by hand "
                              "(LuCI → System → Attended Sysupgrade, or Backup/Flash Firmware) after a config backup."})
    for band, w in (d.get("wifi") or {}).items():
        if w.get("enabled", True) and w.get("weak"):
            issues.append({"id": f"wifi_weak:{w.get('section') or band}", "severity": "high" if w.get("mode") in ("none", "open") else "medium",
                           "title": f"Weak Wi-Fi security on {band}: {w.get('mode')}",
                           "fix": ("Netgear admin page → Wireless → Security Options: WPA2-PSK [AES] or WPA3." if netgear
                                   else "Use the Strong Wi-Fi security fix, or LuCI → Network → Wireless → Encryption: WPA2-PSK (CCMP) or WPA3.")})
    for band, g in (d.get("guest") or {}).items():
        if g.get("enabled") and str(g.get("mode", "")).lower() in ("none", "open", ""):
            issues.append({"id": f"guest_open:{band}", "severity": "medium", "title": f"Guest Wi-Fi on {band} has no password",
                           "fix": "Use the Guest Wi-Fi off fix, or set a password: Netgear admin page → Guest Network."})
    if d.get("wps"):
        issues.append({"id": "wps", "severity": "medium", "title": "WPS is on: its PIN can be brute-forced to get onto your Wi-Fi",
                       "fix": "Use the WPS off fix."})
    up = d.get("upnp") or {}
    if up.get("on"):
        issues.append({"id": "upnp_on", "severity": "medium", "title": "UPnP is on (seen in the router's settings)",
                       "fix": "Use the UPnP off fix."})
    for s in d.get("ssh") or []:
        if s.get("password_auth") and s.get("interface") in ("all", "wan", ""):
            issues.append({"id": f"ssh_password:{s.get('section')}", "severity": "medium",
                           "title": f"SSH on the router accepts passwords on {'every interface' if s.get('interface') in ('all', '') else s['interface']}",
                           "fix": "Add an SSH key in LuCI → System → Administration, then use the SSH keys only fix."})
    if d.get("kind") == "openwrt" and d.get("https_redirect") is False:
        issues.append({"id": "admin_no_https_redirect", "severity": "low",
                       "title": "Admin page doesn't redirect plain HTTP to HTTPS", "fix": "Use the HTTPS admin fix."})
    if d.get("wan_input") and str(d["wan_input"]).upper() not in ("REJECT", "DROP"):
        issues.append({"id": "wan_input_open", "severity": "high", "title": f"Firewall accepts incoming WAN traffic (input = {d['wan_input']})",
                       "fix": "LuCI → Network → Firewall → wan zone → Input: reject."})
    if d.get("unreadable"):
        from .openwrt_ubus import ACL_HINT
        issues.append({"id": "openwrt_unreadable", "severity": "info",
                       "title": f"Couldn't read these settings ({', '.join(d['unreadable'])}): OpenWrt doesn't let "
                                "this login read them over its API, so they're shown as unknown",
                       "fix": ACL_HINT})
    if netgear:
        issues.append({"id": "netgear_manual", "severity": "info",
                       "title": "Check UPnP, WPS and Remote Management by hand (Netgear's API can't read or change them)",
                       "fix": "Admin page → Advanced → Advanced Setup → UPnP (off); Advanced → Advanced Setup → Wireless "
                              "Settings → WPS (off); Advanced → Advanced Setup → Remote Management (off)."})
    devs = {}
    old_devs = (old or {}).get("devices") or {}
    known_set = set(known or [])
    for dv in d.get("devices") or []:
        mac = dv["mac"]
        devs[mac] = old_devs.get(mac) or now
        dv["first_seen"] = devs[mac]
        dv["known"] = mac in known_set
        if old_devs and mac not in old_devs and mac not in known_set:
            label = dv.get("name") or dv.get("model") or "unnamed device"
            issues.append({"id": f"new_device:{mac}", "severity": "low",
                           "title": f"New device on the network: {label} ({mac}{', ' + dv['ip'] if dv.get('ip') else ''})",
                           "fix": "If you recognise it, mark it known in the Network tab; if not, block it on the router "
                                  "and change your Wi-Fi password."})
    for mac, ts in old_devs.items():     # keep devices seen in the last 30 days so a returning phone isn't "new"
        if mac not in devs and now - ts < 30 * 86400:
            devs[mac] = ts
    return issues, devs


def assess(routers: list[dict], prev: dict, now: float, stale_days: int = 180,
           known: dict | None = None) -> tuple[list[dict], dict]:
    """Add 'issues' to each router and build the next state. prev: {ip: {model, firmware, first_seen, fw_since}}."""
    state = {}
    for r in routers:
        ip, old = r["ip"], prev.get(r["ip"]) or {}
        fw = r.get("firmware")
        fw_since = old.get("fw_since") if old and old.get("firmware") == fw else now
        state[ip] = {"model": r.get("model"), "firmware": fw, "os": r.get("os"),
                     "first_seen": old.get("first_seen") or now, "fw_since": fw_since}
        r["first_seen"], r["firmware_since"] = state[ip]["first_seen"], fw_since
        issues = []
        if r.get("upnp"):
            issues.append({"id": "upnp", "severity": "medium",
                           "title": "UPnP is on: any device on your network can open ports to the internet",
                           "fix": "Router admin page → Advanced → UPnP: turn it off, then forward only the ports you need."})
        if r.get("http_admin") and not r.get("https_admin"):
            issues.append({"id": "http_admin", "severity": "low",
                           "title": "Admin page only over plain HTTP: the router password crosses the LAN unencrypted",
                           "fix": "Turn on HTTPS for the admin page if the firmware offers it; sign in only from a wired or trusted device."})
        if r.get("role") == "main" and r.get("internet") and r["internet"].lower() != "up":
            issues.append({"id": "offline", "severity": "medium", "title": f"Router reports its internet connection as {r['internet']}"})
        if old and fw and old.get("firmware") and old["firmware"] != fw:
            issues.append({"id": "firmware_changed", "severity": "info",
                           "title": f"Firmware changed: {old['firmware']} → {fw}"})
        if not old and prev:
            issues.append({"id": "new", "severity": "medium",
                           "title": "New router on the network since the last scan",
                           "fix": "If you didn't add it, find it (address and hardware prefix are in the evidence) and unplug it."})
        if fw and now - fw_since > stale_days * 86400:
            issues.append({"id": "firmware_stale", "severity": "low",
                           "title": f"Same firmware for over {stale_days} days: check for an update",
                           "fix": "Router admin page → Advanced → Administration → Firmware Update → Check."})
        if r.get("details"):
            extra, devs = detail_issues(r, old, (known or {}).get(ip, []), now)
            issues += extra
            state[ip]["devices"] = devs
            if any(i["id"] == "upnp_on" for i in extra):        # the settings are the better source than SSDP
                issues = [i for i in issues if i["id"] != "upnp"]
        elif old.get("devices"):
            state[ip]["devices"] = old["devices"]
        r["issues"] = issues
    for ip, old in prev.items():          # gone routers stay in state a week, so a flapping one isn't "new" again
        if ip not in state and now - (old.get("last_seen") or old.get("first_seen") or now) < 7 * 86400:
            state[ip] = old
    for ip in state:
        if any(r["ip"] == ip for r in routers):
            state[ip]["last_seen"] = now
    return routers, state


# live -----------------------------------------------------------------------------------------------------------
def _gateway() -> str | None:  # pragma: no cover - live
    if IS_LINUX:
        m = re.search(r"default via (\S+)", run(["ip", "-4", "route", "show", "default"]))
    elif IS_MAC:
        m = re.search(r"gateway:\s*(\S+)", run(["route", "-n", "get", "default"]))
    else:
        m = None
    return m.group(1) if m else None


def _neighbours() -> dict[str, str]:  # pragma: no cover - live
    """ip -> hardware address, private IPv4 only."""
    out = {}
    text = run(["ip", "-4", "neigh", "show"]) if IS_LINUX else run(["arp", "-an"])
    for line in text.splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\)? .*?(?:lladdr|at) ([0-9a-f:]{11,17})", line, re.I)
        if m and ipaddress.ip_address(m.group(1)).is_private:
            mac = ":".join(x.zfill(2) for x in m.group(2).lower().split(":"))
            out[m.group(1)] = mac
    return out


def _ssdp_gateways(timeout=3.0) -> set[str]:  # pragma: no cover - live
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
           "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
    found = set()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                break
            if b"internetgatewaydevice" in data.lower():
                found.add(addr[0])
    except OSError:
        pass
    finally:
        s.close()
    return found


def _get(ip: str, path: str, tls: bool, timeout=8.0):   # Netgear admin pages take ~5 s to answer
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE           # routers use self-signed certificates; we only read public pages
            c = http.client.HTTPSConnection(ip, 443, timeout=timeout, context=ctx)
        else:
            c = http.client.HTTPConnection(ip, 80, timeout=timeout)
        c.request("GET", path, headers={"User-Agent": "aegida-routers"})
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read(65536)
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        try:
            c.close()
        except Exception:
            pass


def probe(ip: str) -> dict | None:  # pragma: no cover - live (fixtures cover the parsers)
    info: dict = {"ip": ip}
    cs = _get(ip, "/currentsetting.htm", tls=False)
    if cs and cs[0] == 200:
        p = parse_currentsetting(cs[2].decode("utf-8", "replace"))
        if p:
            info.update(p)
    http_ = _get(ip, "/", tls=False)
    https_ = _get(ip, "/", tls=True)
    redirects_to_https = bool(http_ and 300 <= http_[0] < 400 and
                              str({k.lower(): v for k, v in http_[1].items()}.get("location", "")).startswith("https"))
    info["http_admin"] = bool(http_) and not redirects_to_https
    info["https_admin"] = bool(https_)
    for page in (https_, http_):
        if page and not info.get("os"):
            c = classify_page(*page)
            if c:
                info.update({k: v for k, v in c.items() if not info.get(k)})
    return info if (info.get("os") or info.get("vendor")) else None


def session_for(ip: str, state_dir: Path | None = None, kind: str | None = None):  # pragma: no cover - live
    """A logged-in client for a router with a stored login, or None. Pins the certificate on first use."""
    from . import netgear_soap, openwrt_ubus, router_creds
    sd = Path(state_dir or _CTX["sd"] or ".")
    cred = router_creds.load(sd, ip)
    if not cred:
        return None
    cls = {"netgear": netgear_soap.Netgear, "openwrt": openwrt_ubus.OpenWrt}[kind or cred["kind"]]
    cl = cls(ip, cred["username"], cred["password"], pin=router_creds.get_pin(sd, ip), port=PORT_OVERRIDE.get(ip, 443))
    cl.login()
    if not cl.pin and cl.cert:
        router_creds.set_pin(sd, ip, cl.cert)
        cl.pin = cl.cert
    return cl


def _sign_in(r: dict, sd: Path | None, versions_cache: dict) -> None:  # pragma: no cover - live
    from . import netgear_soap, openwrt_ubus, router_creds
    if not sd:
        return
    try:
        cl = session_for(r["ip"], sd)
    except (router_creds.CredError, netgear_soap.NetgearError, openwrt_ubus.OpenWrtError) as e:
        r["signed_in"], r["login_error"] = False, str(e)[:300]
        return
    if cl is None:
        r["signed_in"] = False
        return
    try:
        if isinstance(cl, openwrt_ubus.OpenWrt):
            if "v" not in versions_cache:
                versions_cache["v"] = openwrt_ubus.versions()
            r["details"] = cl.details(versions_cache["v"])
        else:
            r["details"] = cl.details()
        r["signed_in"] = True
    except (netgear_soap.NetgearError, openwrt_ubus.OpenWrtError) as e:
        r["signed_in"], r["login_error"] = False, str(e)[:300]


def discover(cfg: dict | None = None, state_dir: Path | None = None) -> dict:  # pragma: no cover - live
    c = config(cfg)
    t0 = time.time()
    gw = _gateway()
    neigh = _neighbours()
    ssdp = _ssdp_gateways()
    cands = {ip for ip in [gw, *c["extra"], *ssdp] if ip}
    cands |= {ip for ip, mac in neigh.items() if mac[:8] in ROUTER_OUIS}
    with ThreadPoolExecutor(max_workers=8) as ex:
        found = [r for r in ex.map(probe, sorted(cands)) if r]
    versions_cache: dict = {}
    for r in found:
        _sign_in(r, state_dir, versions_cache)
        r["mac"] = neigh.get(r["ip"])
        r["maker_hint"] = ROUTER_OUIS.get((r["mac"] or "")[:8])
        r["role"] = "main" if r["ip"] == gw else "access point"
        # No SSDP answer at all usually means this host's firewall dropped the replies (the server's firewalld does:
        # the answer to a multicast query isn't tracked as a reply). That's "unknown", not "off".
        r["upnp"] = True if r["ip"] in ssdp else (False if ssdp else None)
        r["name"] = _rdns(r["ip"])
    sf = (state_dir / "routers_state.json") if state_dir else None
    prev = {}
    if sf and sf.exists():
        try:
            prev = json.loads(sf.read_text())
        except ValueError:
            prev = {}
    found, state = assess(found, prev, time.time(), c["stale_days"], c["known"])
    if sf:
        sf.write_text(json.dumps(state, indent=1))
    found.sort(key=lambda r: (r["role"] != "main", ipaddress.ip_address(r["ip"])))
    res = {"routers": found, "stats": {"gateway": gw, "candidates": len(cands), "seconds": round(time.time() - t0, 1),
                                       "at": time.time(), "upnp_checked": bool(ssdp)}}
    _LAST["res"] = res
    return res


def _rdns(ip: str) -> str:  # pragma: no cover - live
    try:
        out = subprocess.run(["getent", "hosts", ip] if IS_LINUX else ["host", "-W", "1", ip],
                             capture_output=True, text=True, timeout=2).stdout
        m = re.search(r"pointer (\S+)\.$", out, re.M) or re.search(rf"^{re.escape(ip)}\s+(\S+)", out, re.M)
        return m.group(1) if m else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def last() -> dict:
    return _LAST["res"] or {"routers": [], "stats": {"enabled": False}}


def findings(res: dict) -> list[Finding]:
    out = []
    for r in res.get("routers") or []:
        label = " ".join(x for x in [r.get("vendor"), r.get("model") or r.get("os")] if x) or "Router"
        for i in r.get("issues") or []:
            out.append(Finding(
                "router", f"router_{i['id']}:{r['ip']}", f"{label} ({r['ip']}): {i['title']}", i["severity"],
                "confirmed" if i["id"] in ("upnp", "http_admin", "firmware_changed", "offline") else "likely",
                {"ip": r["ip"], "role": r.get("role"), "model": r.get("model"), "firmware": r.get("firmware"),
                 "os": r.get("os"), "mac": r.get("mac"), **({"fix": i["fix"]} if i.get("fix") else {})},
                mitre=["T1557"] if i["id"] == "http_admin" else (["T1133"] if i["id"] == "upnp" else [])))
    return out


def collect(cfg: dict | None = None, state_dir: Path | None = None) -> list[Finding]:  # pragma: no cover - live
    _CTX.update(cfg=cfg, sd=state_dir)
    if not config(cfg)["enabled"]:
        _LAST["res"] = {"routers": [], "stats": {"enabled": False}}
        return []
    return findings(discover(cfg, state_dir))
