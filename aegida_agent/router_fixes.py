"""Router fixes, in the same catalog and safety model as host fixes (see fixes.py): the plan is computed from the
live router, re-checked right before applying (refused if anything changed since you approved it), the old values
are recorded for undo, and a failed apply rolls back.

Only for routers with a login stored on this agent (`sudo aegida-agent routers --login IP`).
OpenWrt settings changes go through `uci apply` with rollback: if the change cuts the agent off, the router undoes
it by itself. Firmware updates can't be undone; they need the router's model name typed to approve, are never
automatic, and refuse to run if the internet is down, another router update ran in the last 24 h, or one is running.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Optional

from . import router_creds, routers
from .fixes import Fix, FixError, register
from .util import IS_LINUX

_SESS: dict = {}          # ip -> (ts, client): one login per router per minute, not one per fix


def _sd() -> Optional[Path]:
    return Path(routers._CTX["sd"]) if routers._CTX.get("sd") else None


def _logins(kind: str) -> list[str]:
    sd = _sd()
    if not sd:
        return []
    out = []
    for ip in router_creds.stored(sd):
        try:
            c = router_creds.load(sd, ip)
        except router_creds.CredError:
            continue
        if c and c.get("kind") == kind:
            out.append(ip)
    return out


def _session(ip: str):
    ts, cl = _SESS.get(ip, (0, None))
    if cl is not None and time.time() - ts < 60:
        return cl
    try:
        cl = routers.session_for(ip, _sd())
    except Exception as e:  # noqa: BLE001 - surfaced as "can't check", never a crash
        raise FixError(f"can't sign in to {ip}: {e}") from None
    if cl is None:
        raise FixError(f"no login stored for {ip}")
    _SESS[ip] = (time.time(), cl)
    return cl


class _RouterFix(Fix):
    platform = "linux"
    kind = ""

    def applicable(self) -> bool:
        return IS_LINUX and bool(routers.config(routers._CTX.get("cfg"))["enabled"]) and bool(_logins(self.kind))


# --------------------------------------------------------------------------------------------- OpenWrt settings
class _UciFix(_RouterFix):
    kind = "openwrt"
    configs: tuple = ()

    def wanted(self, uci: dict) -> list[list]:
        """[[config, section, {option: new_value}], ...] for what should change. Empty = nothing to fix."""
        raise NotImplementedError

    def plan(self):
        changes, steps = {}, []
        for ip in _logins("openwrt"):
            cl = _session(ip)
            uci = {c: cl.uci_get(c) for c in self.configs}
            ch = self.wanted(uci)
            if ch:
                changes[ip] = ch
                steps += [f"{ip}: {c}.{s}: " + ", ".join(f"{k} → {v}" for k, v in vals.items()) for c, s, vals in ch]
        if not changes:
            return None
        return {"params": {"routers": changes}, "steps": steps,
                "notes": ["Applied with OpenWrt's automatic rollback: if Aegida can't reach the router afterwards, "
                          "the router undoes the change by itself within 90 seconds."] + self.extra_notes()}

    def extra_notes(self) -> list[str]:
        return []

    def apply(self, params, rec):
        for ip, ch in params["routers"].items():
            cl = _session(ip)
            before = []
            for c, s, vals in ch:
                cur = (cl.uci_get(c) or {}).get(s) or {}
                before.append([c, s, {k: cur.get(k) for k in vals}])
            rec["before"][ip] = before
            cl.apply_uci([tuple(x) for x in ch], verify=lambda cl=cl: bool(cl.call("system", "board")))

    def revert(self, rec):
        for ip, before in rec.get("before", {}).items():
            cl = _session(ip)
            cl.apply_uci([tuple(x) for x in before], verify=lambda cl=cl: bool(cl.call("system", "board")))


@register
class OpenWrtUpnpOff(_UciFix):
    id, title, risk, severity = "router_openwrt_upnp_off", "Turn off UPnP on the OpenWrt router", "low", "medium"
    mitre = ["T1133"]
    configs = ("upnpd",)

    def wanted(self, uci):
        out = []
        for s, v in (uci.get("upnpd") or {}).items():
            if v.get(".type") != "upnpd":
                continue
            vals = {k: "0" for k in ("enabled", "enable_upnp", "enable_natpmp") if v.get(k) == "1"}
            if vals:
                out.append(["upnpd", s, vals])
        return out

    def extra_notes(self):
        return ["Game consoles and some apps that open ports by themselves will stop doing so; forward the ports "
                "they need instead."]


@register
class OpenWrtWpsOff(_UciFix):
    id, title, risk, severity = "router_openwrt_wps_off", "Turn off WPS on the OpenWrt router", "low", "medium"
    configs = ("wireless",)

    def wanted(self, uci):
        return [["wireless", s, {k: "0" for k in ("wps_pushbutton", "wps_label") if v.get(k) == "1"}]
                for s, v in (uci.get("wireless") or {}).items()
                if v.get(".type") == "wifi-iface" and (v.get("wps_pushbutton") == "1" or v.get("wps_label") == "1")]


@register
class OpenWrtHttpsAdmin(_UciFix):
    id, title, risk, severity = "router_openwrt_https_admin", "Redirect the OpenWrt admin page to HTTPS", "low", "low"
    configs = ("uhttpd",)

    def wanted(self, uci):
        m = (uci.get("uhttpd") or {}).get("main") or {}
        if m.get("listen_https") and m.get("redirect_https") not in ("1", "on"):
            return [["uhttpd", "main", {"redirect_https": "1"}]]
        return []


@register
class OpenWrtSshKeysOnly(_UciFix):
    id, title, risk, severity = "router_openwrt_ssh_keys_only", "Allow only SSH keys on the OpenWrt router", "medium", "medium"
    configs = ("dropbear",)

    def plan(self):
        for ip in _logins("openwrt"):
            try:
                keys = _session(ip).call("file", "read", {"path": "/etc/dropbear/authorized_keys"}).get("data", "")
            except Exception:  # noqa: BLE001
                keys = ""
            if "ssh-" not in keys and "ecdsa-" not in keys:
                return None      # refusing: no key installed, this would lock you out of SSH
        return super().plan()

    def wanted(self, uci):
        return [["dropbear", s, {k: "off" for k in ("PasswordAuth", "RootPasswordAuth") if v.get(k, "on") in ("on", "1")}]
                for s, v in (uci.get("dropbear") or {}).items()
                if v.get(".type") == "dropbear" and (v.get("PasswordAuth", "on") in ("on", "1") or v.get("RootPasswordAuth", "on") in ("on", "1"))]

    def extra_notes(self):
        return ["Only offered because an SSH key is installed on the router; sign-in to LuCI (the web page) is unchanged."]


@register
class OpenWrtStrongWifi(_UciFix):
    id, title, risk, severity = "router_wifi_strong_security", "Switch weak WPA Wi-Fi to WPA2 (AES) on the OpenWrt router", "medium", "medium"
    configs = ("wireless",)
    WEAK_PSK = ("psk", "psk-tkip", "psk+tkip", "psk-mixed", "psk-mixed+tkip", "psk-mixed+tkip+ccmp")

    def wanted(self, uci):
        return [["wireless", s, {"encryption": "psk2+ccmp"}] for s, v in (uci.get("wireless") or {}).items()
                if v.get(".type") == "wifi-iface" and str(v.get("encryption", "")).lower() in self.WEAK_PSK]

    def extra_notes(self):
        return ["Your Wi-Fi password stays the same. Very old devices (from before ~2006) may no longer connect.",
                "Open or WEP networks aren't changed automatically: they need a new password, set it in LuCI."]


# --------------------------------------------------------------------------------------------- Netgear settings
@register
class NetgearGuestOff(_RouterFix):
    id, title, risk, severity = "router_guest_wifi_off", "Turn off password-less guest Wi-Fi on the Netgear router", "low", "medium"
    kind = "netgear"

    def plan(self):
        bands = {}
        for ip in _logins("netgear"):
            g = _session(ip).guest()
            open_ = [b for b, v in g.items() if v.get("enabled") and str(v.get("mode", "")).lower() in ("none", "open", "")]
            if open_:
                bands[ip] = sorted(open_)
        if not bands:
            return None
        return {"params": {"bands": bands}, "steps": [f"{ip}: guest Wi-Fi off on {', '.join(b)}" for ip, b in bands.items()],
                "notes": ["Guests lose Wi-Fi until you turn it back on (Revert does that)."]}

    def apply(self, params, rec):
        for ip, bands in params["bands"].items():
            cl = _session(ip)
            for b in bands:
                cl.set_guest(b, False)
                rec["before"].setdefault(ip, []).append(b)

    def revert(self, rec):
        for ip, bands in rec.get("before", {}).items():
            for b in bands:
                _session(ip).set_guest(b, True)


# --------------------------------------------------------------------------------------------- firmware
LOCK = "router-update.json"


def _preflight(sd: Path, ip: str) -> None:
    import socket
    p = sd / LOCK
    hist = json.loads(p.read_text()) if p.exists() else {}
    now = time.time()
    running = [k for k, v in hist.items() if v.get("state") == "running" and now - v.get("at", 0) < 20 * 60]
    if running:
        raise FixError(f"another router update is running ({', '.join(running)}); try again once it's back")
    recent = [k for k, v in hist.items() if now - v.get("at", 0) < 24 * 3600]
    if recent:
        raise FixError(f"a router was updated in the last 24 hours ({', '.join(recent)}); one update a day, so a "
                       "bad one can be noticed before the next")
    try:
        socket.create_connection(("downloads.openwrt.org", 443), timeout=8).close()
    except OSError:
        raise FixError("the internet looks down from here; not starting a firmware update") from None


def _mark(sd: Path, ip: str, state: str) -> None:
    p = sd / LOCK
    hist = json.loads(p.read_text()) if p.exists() else {}
    hist[ip] = {"state": state, "at": time.time()}
    p.write_text(json.dumps(hist))


class _FirmwareFix(_RouterFix):
    reversible = False
    risk = "high"
    severity = "medium"

    def params_match(self, approved, fresh):
        return approved == fresh

    def apply(self, params, rec):
        sd = _sd()
        for ip, p in params["routers"].items():
            _preflight(sd, ip)
            _mark(sd, ip, "running")
            try:
                res = self.update(_session(ip), p)
            finally:
                _SESS.pop(ip, None)
            _mark(sd, ip, "done" if res.get("updated") else "check")
            rec["before"][ip] = {"from": p["from"], "result": res}
            if not res.get("back"):
                raise FixError(f"{ip} didn't come back within 10 minutes. Give it a few more minutes, then check its "
                               "lights; if it stays down, power-cycle it once. Don't unplug it during an update.")
            if not res.get("updated"):
                raise FixError(f"{ip} came back on {res.get('firmware')}, not {p['to']}")


@register
class NetgearFirmware(_FirmwareFix):
    id, title, kind = "router_firmware_update_netgear", "Install the Netgear router's firmware update", "netgear"

    def plan(self):
        out = {}
        for ip in _logins("netgear"):
            cl = _session(ip)
            from .netgear_soap import fields, firmware
            fw = firmware(fields(cl.call("DeviceConfig", "CheckNewFirmware")))
            if fw["update"]:
                out[ip] = {"model": cl.info().get("model") or "router", "from": fw["current"], "to": fw["latest"]}
                notes = fw.get("notes", "")
        if not out:
            return None
        models = sorted({v["model"] for v in out.values()})
        return {"params": {"routers": out}, "confirm_word": models[0].upper(),
                "steps": [f"{ip} ({v['model']}): {v['from']} → {v['to']}; the router downloads and checks Netgear's image itself, "
                          "then restarts (Wi-Fi and internet drop for 3-8 minutes)" for ip, v in out.items()],
                "notes": ["Can't be undone from Aegida.", "Don't unplug the router while it updates.",
                          f"Release notes: {notes[:500]}" if notes else "Release notes: see netgear.com support for your model."]}

    def update(self, cl, p):
        cl.start_firmware_update()
        return cl.wait_back(p["to"])


@register
class OpenWrtFirmware(_FirmwareFix):
    id, title, kind = "router_firmware_update_openwrt", "Install the OpenWrt router's firmware update", "openwrt"

    def plan(self):
        from . import openwrt_ubus
        out = {}
        vers = openwrt_ubus.versions()
        if not vers:
            return None
        for ip in _logins("openwrt"):
            fp = _session(ip).firmware_plan(vers)
            if fp:
                out[ip] = fp
        if not out:
            return None
        names = sorted({v["board_name"] for v in out.values()})
        return {"params": {"routers": out}, "confirm_word": names[0].upper(),
                "steps": [f"{ip} ({v['model']}): OpenWrt {v['from']} → {v['to']}, settings kept. Image "
                          f"{v['url'].rsplit('/', 1)[-1]} from downloads.openwrt.org, sha256 {v['sha256'][:16]}… checked "
                          "against the official list before upload; the router checks it again before flashing."
                          for ip, v in out.items()],
                "notes": ["Can't be undone from Aegida.", "Wi-Fi from this access point drops for 3-6 minutes.",
                          "Extra packages you installed yourself may need reinstalling after the update."]}

    def update(self, cl, p):
        cl.firmware_update(p)
        return cl.wait_back(p["to"])
