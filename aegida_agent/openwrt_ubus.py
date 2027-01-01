"""OpenWrt: ubus JSON-RPC over HTTPS (https://<router>/ubus), the API LuCI itself uses.

Reads: board/release, UCI settings for Wi-Fi, WPS, UPnP, SSH (dropbear), the admin web server and the firewall.
Changes: `uci set` + `uci apply {rollback: true}` + `uci confirm` only after the agent checks it can still reach the
router. If a change cuts the agent off, OpenWrt reverts it by itself after the timeout.
Firmware: same-series updates only (e.g. 24.10.2 -> 24.10.4). The image is picked from the board's own target and
profile, and its sha256 must match both the official profiles.json and sha256sums before anything is uploaded.

Layers: summarize()/pick_image()/pick_version() are pure and tested; OpenWrt is the live client.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.request
import uuid

from . import router_http
from .router_creds import scrub

NULL_SESSION = "0" * 32
DOWNLOADS = "https://downloads.openwrt.org"
UBUS_ERR = {1: "invalid command", 2: "invalid argument", 3: "method not found", 4: "not found", 5: "no data",
            6: "permission denied", 7: "timeout", 8: "not supported", 9: "unknown error", 10: "connection failed"}
WEAK_ENC = ("none", "wep", "psk", "psk-tkip", "psk+tkip", "psk-mixed+tkip", "owe-transition")


class OpenWrtError(Exception):
    pass


class AuthError(OpenWrtError):
    pass


class PermissionDenied(AuthError):
    """Signed in, but this account's rpcd ACL doesn't allow one call (OpenWrt answers ubus status 6).
    Even root only gets the uci configs some installed ACL file lists: without luci-app-upnp, for example,
    `uci get upnpd` is refused rather than reported missing."""


ACL_PATH = "/usr/share/rpcd/acl.d/aegida.json"
ACL_HINT = (f"On the router, create {ACL_PATH} with "
            '{"aegida":{"description":"Aegida","read":{"uci":["wireless","upnpd","dropbear","uhttpd","firewall"]},'
            '"write":{"uci":["wireless","upnpd","dropbear","uhttpd"]}}} '
            "then run: /etc/init.d/rpcd reload   (root gets every ACL group, so this is all it needs)")


# pure -----------------------------------------------------------------------------------------------------------
def summarize(board: dict, uci: dict[str, dict]) -> dict:
    """Settings that matter for security, from `system board` and `uci get` results. No secrets kept."""
    wl = uci.get("wireless") or {}
    wifi, wps = {}, []
    for sec, v in wl.items():
        if v.get(".type") != "wifi-iface":
            continue
        enc = str(v.get("encryption", "none")).lower()
        name = f"{v.get('ssid', sec)} ({v.get('device', '?')})"
        wifi[name] = {"section": sec, "ssid": v.get("ssid", ""), "mode": enc, "enabled": v.get("disabled", "0") != "1",
                      "weak": enc in WEAK_ENC or enc.startswith("wep"), "mode_ap": v.get("mode") == "ap"}
        if v.get("wps_pushbutton") == "1" or v.get("wps_label") == "1":
            wps.append(sec)
    # A config that is None couldn't be read (permission): its settings are unknown, never assumed off.
    up = uci.get("upnpd") or {}
    upnp_secs = [s for s, v in up.items() if v.get(".type") == "upnpd"]
    upnp_on = any((up[s].get("enabled") or up[s].get("enable_upnp")) == "1" for s in upnp_secs)
    upnp_known = uci.get("upnpd") is not None
    db = uci.get("dropbear") or {}
    ssh = [{"section": s, "password_auth": v.get("PasswordAuth", "on") in ("on", "1"),
            "root_password": v.get("RootPasswordAuth", "on") in ("on", "1"),
            "interface": v.get("Interface", "") or "all", "port": v.get("Port", "22")}
           for s, v in db.items() if v.get(".type") == "dropbear"]
    uh = (uci.get("uhttpd") or {}).get("main") or {}
    fw = uci.get("firewall") or {}
    wan_input = [v.get("input") for v in fw.values() if v.get(".type") == "zone" and v.get("name") == "wan"]
    rel = board.get("release") or {}
    return {"kind": "openwrt", "model": board.get("model"), "board_name": board.get("board_name"),
            "hostname": board.get("hostname"),
            "release": {"version": rel.get("version"), "revision": rel.get("revision"), "target": rel.get("target")},
            "wifi": wifi, "wps": wps,
            "upnp": {"installed": bool(upnp_secs) if upnp_known else None, "on": upnp_on if upnp_known else None,
                     "sections": upnp_secs},
            "ssh": ssh if uci.get("dropbear") is not None else None,
            "https_redirect": uh.get("redirect_https") in ("1", "on") if uci.get("uhttpd") is not None else None,
            "wan_input": wan_input[0] if wan_input else None}


def pick_version(current: str, versions: dict) -> dict:
    """Latest update in the SAME release series (24.10.x). A new series is reported, not auto-installed: major
    upgrades can change config formats and are safer done by hand."""
    cur = current or ""
    series = ".".join(cur.split(".")[:2])
    stable = versions.get("stable_version") or ""
    # downloads.openwrt.org/.versions.json lists versions_list (newest first) and stable_version
    listed = list(versions.get("versions_list") or []) + [stable, versions.get("oldstable_version") or ""]
    cands = [v for v in listed if v and v.startswith(series + ".") and "rc" not in v]
    same = max(cands, key=_vkey) if cands else None
    upd = bool(same and _vkey(same) > _vkey(cur))
    newer_series = bool(stable and _vkey(stable)[:2] > _vkey(cur)[:2])
    return {"current": cur, "latest": same if upd else cur, "update": upd, "new_series": stable if newer_series else None}


def _vkey(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v or "0"))


def pick_image(profiles: dict, board_name: str) -> dict:
    """The sysupgrade image for exactly this board, from the release's profiles.json."""
    for pid, prof in (profiles.get("profiles") or {}).items():
        if board_name in (prof.get("supported_devices") or []) or pid == board_name.replace(",", "_"):
            imgs = [i for i in prof.get("images", []) if i.get("type") == "sysupgrade"]
            if len(imgs) != 1:
                raise OpenWrtError(f"expected one sysupgrade image for {board_name}, found {len(imgs)}")
            i = imgs[0]
            if not re.fullmatch(r"[\w.+-]+", i.get("name", "")) or not re.fullmatch(r"[0-9a-f]{64}", i.get("sha256", "")):
                raise OpenWrtError("profiles.json has a malformed image entry")
            return {"profile": pid, "name": i["name"], "sha256": i["sha256"]}
    raise OpenWrtError(f"no image for board {board_name!r} in this release")


# live -----------------------------------------------------------------------------------------------------------
class OpenWrt:
    def __init__(self, ip: str, username: str, password: str, pin: str | None = None, port: int = 443):
        self.ip, self.username, self._password, self.pin, self.port = ip, username, password, pin, port
        self.session = None
        self.cert = None
        self._id = 0

    def _rpc(self, params: list, timeout=20) -> object:
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": "call", "params": params}).encode()
        try:
            st, h, data, fp = router_http.request(self.ip, "/ubus", body, {"Content-Type": "application/json"},
                                                  pin=self.pin, port=self.port, timeout=timeout)
        except router_http.RouterHTTPError as e:
            raise OpenWrtError(scrub(e, self._password)) from None
        self.cert = fp
        try:
            j = json.loads(data)
        except ValueError:
            raise OpenWrtError(f"ubus answered HTTP {st} with non-JSON") from None
        if "error" in j:
            if j["error"].get("code") == -32002:
                raise AuthError("access denied (session expired or not allowed)")
            raise OpenWrtError(f"ubus error: {j['error'].get('message')}")
        res = j.get("result") or [9]
        if res[0] != 0:
            if res[0] == 6:
                what = f"{params[1]}.{params[2]}"
                if isinstance(params[3], dict) and params[3].get("config"):
                    what += f" {params[3]['config']}"
                raise PermissionDenied(f"{what}: permission denied for this login")
            raise OpenWrtError(f"{params[1]}.{params[2]}: {UBUS_ERR.get(res[0], res[0])}")
        return res[1] if len(res) > 1 else {}

    def login(self) -> None:
        try:
            r = self._rpc([NULL_SESSION, "session", "login",
                           {"username": self.username, "password": self._password, "timeout": 600}])
        except AuthError:
            raise AuthError("OpenWrt login refused: check the username/password (usually 'root' and the LuCI password)") from None
        self.session = r.get("ubus_rpc_session")
        if not self.session:
            raise AuthError("OpenWrt login gave no session")

    def call(self, obj: str, method: str, args: dict | None = None, timeout=20, _retry=True):
        if not self.session:
            self.login()
        try:
            return self._rpc([self.session, obj, method, args or {}], timeout=timeout)
        except AuthError:
            if not _retry:
                raise
            self.session = None
            return self.call(obj, method, args, timeout, _retry=False)

    def uci_get(self, config: str) -> dict | None:
        """The config's sections; {} if it doesn't exist; None if this login may not read it."""
        try:
            return self.call("uci", "get", {"config": config}).get("values") or {}
        except PermissionDenied:
            return None
        except OpenWrtError as e:
            if "not found" in str(e):
                return {}
            raise

    def details(self, versions: dict | None = None) -> dict:
        board = self.call("system", "board")
        uci = {c: self.uci_get(c) for c in ("wireless", "upnpd", "dropbear", "uhttpd", "firewall")}
        d = summarize(board, uci)
        d["errors"] = []
        d["unreadable"] = sorted(c for c, v in uci.items() if v is None)
        try:
            d["uptime_s"] = self.call("system", "info").get("uptime")
        except OpenWrtError:
            pass
        try:
            d["devices"] = self.devices()
        except OpenWrtError as e:
            d["errors"].append(f"devices: {e}")
        if versions:
            d["firmware"] = pick_version(d["release"]["version"], versions)
        return d

    def devices(self) -> list[dict]:
        """Wi-Fi clients associated with this access point (hostapd), by MAC."""
        out = []
        for obj in self._hostapd_objects():
            try:
                cl = self.call(obj, "get_clients").get("clients") or {}
            except OpenWrtError:
                continue
            for mac, v in cl.items():
                out.append({"mac": mac.lower(), "ip": "", "name": "", "link": "wifi", "ssid": obj.split(".", 1)[-1],
                            "signal": str(v.get("signal", "")), "blocked": False})
        return out

    def _hostapd_objects(self) -> list[str]:
        # ubus "list" needs no session payload; objects look like hostapd.phy0-ap0
        body = json.dumps({"jsonrpc": "2.0", "id": 0, "method": "list", "params": [self.session or NULL_SESSION, "hostapd.*"]}).encode()
        try:
            st, h, data, fp = router_http.request(self.ip, "/ubus", body, {"Content-Type": "application/json"}, pin=self.pin, port=self.port)
            return sorted((json.loads(data).get("result") or {}).keys())
        except (router_http.RouterHTTPError, ValueError):
            return []

    # changes ------------------------------------------------------------------------------------------------------
    def apply_uci(self, changes: list[tuple[str, str, dict]], verify) -> None:
        """changes: [(config, section, {option: value or None})]. None deletes the option.
        Applied with rollback; confirmed only if verify() (the agent can still reach and read the router) passes."""
        for config, section, values in changes:
            sets = {k: v for k, v in values.items() if v is not None}
            if sets:
                self.call("uci", "set", {"config": config, "section": section, "values": sets})
            for k in [k for k, v in values.items() if v is None]:
                self.call("uci", "delete", {"config": config, "section": section, "option": k})
        self.call("uci", "apply", {"rollback": True, "timeout": 90}, timeout=30)
        time.sleep(5)
        try:
            ok = verify()
        except Exception:
            ok = False
        if not ok:
            raise OpenWrtError("couldn't confirm the router after the change; OpenWrt will undo it by itself within 90 s")
        self.call("uci", "confirm", {})

    def firmware_plan(self, versions: dict) -> dict | None:
        board = self.call("system", "board")
        rel = board.get("release") or {}
        v = pick_version(rel.get("version"), versions)
        if not v["update"]:
            return None
        base = f"{DOWNLOADS}/releases/{v['latest']}/targets/{rel.get('target')}"
        profiles = json.loads(_fetch(f"{base}/profiles.json", 4 << 20))
        img = pick_image(profiles, board.get("board_name", ""))
        return {"board_name": board.get("board_name"), "model": board.get("model"), "from": rel.get("version"),
                "to": v["latest"], "url": f"{base}/{img['name']}", "sha256": img["sha256"], "sums_url": f"{base}/sha256sums"}

    def firmware_update(self, plan: dict) -> dict:
        sums = _fetch(plan["sums_url"], 2 << 20).decode()
        name = plan["url"].rsplit("/", 1)[-1]
        if f"{plan['sha256']} *{name}" not in sums and f"{plan['sha256']}  {name}" not in sums:
            raise OpenWrtError("image checksum in profiles.json doesn't match the official sha256sums; aborted")
        img = _fetch(plan["url"], 64 << 20)
        if hashlib.sha256(img).hexdigest() != plan["sha256"]:
            raise OpenWrtError("downloaded image's sha256 doesn't match the official checksum; aborted, nothing sent")
        self._upload("/tmp/aegida-sysupgrade.bin", img)
        try:
            v = self.call("system", "validate_firmware_image", {"path": "/tmp/aegida-sysupgrade.bin"}, timeout=60)
            if not v.get("valid"):
                raise OpenWrtError(f"the router rejected the image: {v.get('tests')}")
            self.call("system", "sysupgrade", {"path": "/tmp/aegida-sysupgrade.bin", "keep_settings": True}, timeout=30)
        except OpenWrtError as e:
            if "method not found" not in str(e):
                raise
            self.call("rpc-sys", "upgrade_test", {}, timeout=60)           # pre-21.02 releases
            self.call("rpc-sys", "upgrade_start", {"keep": True}, timeout=30)
        return {"started": True}

    def _upload(self, path: str, data: bytes) -> None:
        b = uuid.uuid4().hex
        parts = [("sessionid", self.session.encode()), ("filename", path.encode()), ("filemode", b"0600")]
        body = b"".join(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n'.encode() + v + b"\r\n"
                        for k, v in parts)
        body += (f'--{b}\r\nContent-Disposition: form-data; name="filedata"; filename="sysupgrade.bin"\r\n'
                 f'Content-Type: application/octet-stream\r\n\r\n').encode() + data + f"\r\n--{b}--\r\n".encode()
        st, h, resp, fp = router_http.request(self.ip, "/cgi-bin/cgi-upload", body,
                                              {"Content-Type": f"multipart/form-data; boundary={b}"}, pin=self.pin, port=self.port, timeout=120)
        if st != 200:
            raise OpenWrtError(f"image upload failed (HTTP {st})")

    def wait_back(self, expect_version: str, timeout: float = 600) -> dict:
        end = time.time() + timeout
        time.sleep(90)
        while time.time() < end:
            try:
                self.session = None
                ver = (self.call("system", "board").get("release") or {}).get("version")
                if ver:
                    return {"back": True, "firmware": ver, "updated": ver == expect_version}
            except (OpenWrtError, OSError):
                pass
            time.sleep(20)
        return {"back": False}


def _fetch(url: str, limit: int) -> bytes:
    if not url.startswith(DOWNLOADS + "/"):
        raise OpenWrtError("refusing to download from anywhere but downloads.openwrt.org")
    req = urllib.request.Request(url, headers={"User-Agent": "aegida-agent"})
    with urllib.request.urlopen(req, timeout=60) as r:   # normal CA verification for openwrt.org
        data = r.read(limit + 1)
    if len(data) > limit:
        raise OpenWrtError(f"download larger than expected: {url}")
    return data


def versions() -> dict:
    try:
        return json.loads(_fetch(f"{DOWNLOADS}/.versions.json", 1 << 16))
    except Exception:
        return {}
