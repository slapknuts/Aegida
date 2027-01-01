"""Netgear stock firmware: the SOAP API the Nighthawk app uses, at https://<router>/soap/server_sa/.

Reads model/firmware, connected devices, Wi-Fi and guest Wi-Fi security MODES (never Wi-Fi passwords: the key
fields are dropped by the parser and GetWPASecurityKeys is never called), firmware-update availability.
Changes: guest Wi-Fi on/off, firmware update. Netgear's API has no switch for UPnP, WPS or remote management.

Layers: envelope()/fields()/devices()/wifi_security() are pure and tested; Netgear is the live client.
"""
from __future__ import annotations

import html
import re
import time
from xml.sax.saxutils import escape

from . import router_http
from .router_creds import scrub

SESSION_ID = "A7D88AE69687E58D9A00"   # fixed value the Netgear app sends; the real session is the login cookie
URN = "urn:NETGEAR-ROUTER:service:{svc}:1"
_SECRET_FIELDS = re.compile(r"(key|passphrase|password|psk)", re.I)


class NetgearError(Exception):
    pass


class AuthError(NetgearError):
    pass


# pure -----------------------------------------------------------------------------------------------------------
def envelope(svc: str, method: str, params: dict | None = None) -> bytes:
    body = "".join(f"<{k}>{escape(str(v))}</{k}>" for k, v in (params or {}).items())
    return (f'<?xml version="1.0" encoding="utf-8" ?>'
            f'<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/" '
            f'SOAP-ENV:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
            f'<SOAP-ENV:Header><SessionID>{SESSION_ID}</SessionID></SOAP-ENV:Header>'
            f'<SOAP-ENV:Body><M1:{method} xmlns:M1="{URN.format(svc=svc)}">{body}</M1:{method}>'
            f'</SOAP-ENV:Body></SOAP-ENV:Envelope>').encode()


def fields(xml: str) -> dict:
    """Flat leaf elements -> values. Regex, not an XML parser: router replies are small and flat, and this can't be
    made to expand entities. Secret-looking fields are dropped here so they can't travel any further."""
    out = {}
    for tag, val in re.findall(r"<([A-Za-z_][\w]*)>([^<>]*)</\1>", xml or ""):
        if _SECRET_FIELDS.search(tag):
            continue
        out[tag] = html.unescape(val.strip())[:500]
    return out


def response_code(xml: str) -> str:
    m = re.search(r"<ResponseCode>\s*(\d+)\s*</ResponseCode>", xml or "")
    return m.group(1) if m else ""


def devices(xml: str) -> list[dict]:
    """GetAttachDevice2: <Device><IP/><Name/><MAC/><ConnectionType/><SSID/>...</Device>"""
    out = []
    for block in re.findall(r"<Device>(.*?)</Device>", xml or "", re.S):
        f = fields(block)
        mac = (f.get("MAC") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
            continue
        out.append({"mac": mac, "ip": f.get("IP") or "", "name": (f.get("Name") or "")[:80],
                    "link": f.get("ConnectionType") or "", "ssid": (f.get("SSID") or "")[:64],
                    "signal": f.get("SignalStrength") or "", "blocked": (f.get("AllowOrBlock") or "").lower() == "block",
                    "type": f.get("DeviceType") or "", "model": (f.get("DeviceModel") or "")[:64]})
    return out


def wifi_security(f: dict) -> dict:
    """WLANConfiguration GetInfo/Get5GInfo -> {'enabled', 'ssid', 'mode', 'weak'}."""
    mode = f.get("NewWPAEncryptionModes") or f.get("NewBasicEncryptions") or ""
    m = mode.upper()
    weak = (not m or m in ("NONE", "OPEN", "DISABLE") or "WEP" in m or "TKIP" in m or m in ("WPA-PSK", "WPA"))
    return {"enabled": f.get("NewEnable", "1") != "0", "ssid": f.get("NewSSID", "")[:64], "mode": mode or "none",
            "weak": weak}


def firmware(f: dict) -> dict:
    cur, new = f.get("CurrentVersion") or f.get("NewCurrentVersion"), f.get("NewVersion") or f.get("NewNewVersion")
    note = re.sub(r"\s+", " ", f.get("ReleaseNote") or f.get("NewReleaseNote") or "")[:1200]
    return {"current": cur, "latest": new or cur, "update": bool(new and new != cur), "notes": note}


# live -----------------------------------------------------------------------------------------------------------
class Netgear:
    def __init__(self, ip: str, username: str, password: str, pin: str | None = None, port: int = 443):
        self.ip, self.username, self._password, self.pin, self.port = ip, username, password, pin, port
        self.cookie = ""
        self.cert = None

    def _post(self, svc: str, method: str, params: dict | None = None, auth: bool = True) -> str:
        hdr = {"SOAPAction": f"{URN.format(svc=svc)}#{method}", "Content-Type": 'text/xml; charset="utf-8"'}
        if auth and self.cookie:
            hdr["Cookie"] = self.cookie
        try:
            st, h, body, fp = router_http.request(self.ip, "/soap/server_sa/", envelope(svc, method, params), hdr,
                                                  pin=self.pin, port=self.port, timeout=30)
        except router_http.RouterHTTPError as e:
            raise NetgearError(scrub(e, self._password)) from None
        self.cert = fp
        if method == "SOAPLogin" and h.get("set-cookie"):
            self.cookie = h["set-cookie"].split(";")[0]
        return body.decode("utf-8", "replace")

    def call(self, svc: str, method: str, params: dict | None = None, _retry: bool = True) -> str:
        if not self.cookie:
            self.login()
        xml = self._post(svc, method, params)
        code = response_code(xml)
        if code == "401" and _retry:
            self.cookie = ""
            return self.call(svc, method, params, _retry=False)
        if code in ("401",):
            raise AuthError("the router refused the stored login")
        if code and code not in ("0", "00", "000", "0000", "1", "001"):
            raise NetgearError(f"{svc}#{method} returned code {code}" + (" (not supported on this firmware)" if code in ("501", "404") else ""))
        return xml

    def login(self) -> None:
        xml = self._post("DeviceConfig", "SOAPLogin", {"Username": self.username, "Password": self._password}, auth=False)
        if response_code(xml) not in ("0", "00", "000", "0000") or not self.cookie:
            raise AuthError("Netgear login refused: check the admin username/password "
                            "(the Nighthawk app's login, usually 'admin')")

    # reads
    def info(self) -> dict:
        f = fields(self.call("DeviceInfo", "GetInfo"))
        return {"model": f.get("ModelName") or f.get("Description"), "firmware": f.get("Firmwareversion"),
                "serial_tail": (f.get("SerialNumber") or "")[-4:], "name": f.get("DeviceName")}

    def details(self) -> dict:
        d: dict = {"kind": "netgear", "info": self.info(), "errors": []}

        def attempt(key, fn):
            try:
                d[key] = fn()
            except AuthError:
                raise
            except NetgearError as e:
                d["errors"].append(f"{key}: {e}")
        attempt("devices", lambda: devices(self.call("DeviceInfo", "GetAttachDevice2")))
        attempt("firmware", lambda: firmware(fields(self.call("DeviceConfig", "CheckNewFirmware"))))
        attempt("wifi", lambda: {"2.4 GHz": wifi_security(fields(self.call("WLANConfiguration", "GetInfo"))),
                                 "5 GHz": wifi_security(fields(self.call("WLANConfiguration", "Get5GInfo")))})
        attempt("guest", self.guest)
        return d

    def guest(self) -> dict:
        out = {}
        for band, getter, info in (("2.4 GHz", "GetGuestAccessEnabled", "GetGuestAccessNetworkInfo"),
                                   ("5 GHz", "Get5GGuestAccessEnabled", "Get5GGuestAccessNetworkInfo")):
            try:
                on = fields(self.call("WLANConfiguration", getter)).get("NewGuestAccessEnabled") == "1"
            except NetgearError:
                continue
            sec = {}
            if on:
                try:
                    f = fields(self.call("WLANConfiguration", info))
                    sec = {"ssid": f.get("NewSSID", "")[:64], "mode": f.get("NewSecurityMode", "")}
                except NetgearError:
                    pass
            out[band] = {"enabled": on, **sec}
        return out

    # changes (every set is wrapped in ConfigurationStarted/Finished, as the API requires)
    def _set(self, svc: str, method: str, params: dict) -> None:
        self.call("DeviceConfig", "ConfigurationStarted", {"NewSessionID": SESSION_ID})
        try:
            self.call(svc, method, params)
        finally:
            self.call("DeviceConfig", "ConfigurationFinished", {"NewStatus": "ChangesApplied"})

    def set_guest(self, band: str, on: bool) -> None:
        method = {"2.4 GHz": "SetGuestAccessEnabled", "5 GHz": "Set5GGuestAccessEnabled"}[band]
        key = "NewGuestAccessEnabled"
        self._set("WLANConfiguration", method, {key: "1" if on else "0"})

    def start_firmware_update(self) -> None:
        self._set("DeviceConfig", "UpdateNewFirmware", {"YesOrNo": "1"})

    def wait_back(self, expect_version: str, timeout: float = 600) -> dict:
        """After a firmware update: wait for the router to come back on the new version."""
        end = time.time() + timeout
        time.sleep(60)
        while time.time() < end:
            try:
                self.cookie = ""
                fw = self.info().get("firmware")
                if fw:
                    return {"back": True, "firmware": fw, "updated": fw.lstrip("Vv") == expect_version.lstrip("Vv")}
            except (NetgearError, OSError):
                pass
            time.sleep(20)
        return {"back": False}
