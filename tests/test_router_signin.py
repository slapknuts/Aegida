"""Signing in to routers: credential store, Netgear SOAP and OpenWrt ubus clients against fake routers over real
HTTPS (with certificate pinning), issues from details, router fixes (apply / verify / undo / rollback), firmware
safety rules, and the rule that a router password never reaches any output."""
import json
import re
import ssl
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegida_agent import (fixes, netgear_soap, openwrt_ubus, router_creds, router_fixes,  # noqa: E402
                          router_http, routers)
from aegida_console import server  # noqa: E402

PW = "s3cret-PW!xyz"
WIFI_KEY = "wifi-pass-should-never-appear"


# ------------------------------------------------------------------------------------------------- fake routers
class FakeNetgear:
    def __init__(self):
        self.guest24 = True
        self.calls = []
        self.expire_next = False
        self.firmware_started = False

    def handle(self, action: str, body: str, cookie: str) -> str:
        svc, method = action.split(":service:")[1].split(":1#")
        self.calls.append(method)
        if method == "SOAPLogin":
            ok = f"<Username>admin</Username>" in body and f"<Password>{PW}</Password>" in body
            return ("000", {}, "sess=abc") if ok else ("401", {}, None)
        if cookie != "sess=abc" or self.expire_next:
            self.expire_next = False
            return ("401", {}, None)
        data = {
            "GetInfo": ({"ModelName": "R6400", "Firmwareversion": "V1.0.1.2", "SerialNumber": "ABC12345",
                         "NewWPAPassphrase": WIFI_KEY} if svc == "DeviceInfo"
                        else {"NewSSID": "home", "NewWPAEncryptionModes": "WPA2-PSK", "NewEnable": "1"}),
            "Get5GInfo": {"NewSSID": "home-5g", "NewWPAEncryptionModes": "WPA-PSK", "NewEnable": "1"},
            "CheckNewFirmware": {"CurrentVersion": "V1.0.1.2", "NewVersion": "V1.2.16.120", "ReleaseNote": "Security fixes."},
            "GetGuestAccessEnabled": {"NewGuestAccessEnabled": "1" if self.guest24 else "0"},
            "Get5GGuestAccessEnabled": {"NewGuestAccessEnabled": "0"},
            "GetGuestAccessNetworkInfo": {"NewSSID": "guest", "NewSecurityMode": "None", "NewKey": WIFI_KEY},
            "ConfigurationStarted": {}, "ConfigurationFinished": {},
        }
        if method == "GetAttachDevice2":
            return ("000", {"__raw": "<NewAttachDevice><Device><IP>10.0.0.20</IP><Name>phone</Name><MAC>AA:BB:CC:DD:EE:01</MAC>"
                                     "<ConnectionType>5GHz</ConnectionType><SSID>home-5g</SSID></Device>"
                                     "<Device><IP>10.0.0.21</IP><Name>tv</Name><MAC>aa:bb:cc:dd:ee:02</MAC>"
                                     "<ConnectionType>wired</ConnectionType></Device></NewAttachDevice>"}, None)
        if method == "SetGuestAccessEnabled":
            self.guest24 = "<NewGuestAccessEnabled>1</NewGuestAccessEnabled>" in body
            return ("000", {}, None)
        if method == "UpdateNewFirmware":
            self.firmware_started = True
            return ("000", {}, None)
        if method in data:
            return ("000", data[method], None)
        return ("501", {}, None)


def soap_reply(code, fields):
    raw = fields.pop("__raw", "")
    inner = "".join(f"<{k}>{v}</{k}>" for k, v in fields.items())
    return (f'<?xml version="1.0"?><soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/">'
            f"<soap-env:Body><m:R>{inner}{raw}</m:R><ResponseCode>{code}</ResponseCode></soap-env:Body></soap-env:Envelope>")


class FakeOpenWrt:
    def __init__(self):
        self.applied = {
            "wireless": {"radio0": {".type": "wifi-device"},
                         "default_radio0": {".type": "wifi-iface", "device": "radio0", "ssid": "home", "encryption": "psk-mixed+tkip",
                                            "key": WIFI_KEY, "wps_pushbutton": "1", "mode": "ap"}},
            "upnpd": {"config": {".type": "upnpd", "enabled": "1"}},
            "dropbear": {"main": {".type": "dropbear", "PasswordAuth": "on", "RootPasswordAuth": "on"}},
            "uhttpd": {"main": {".type": "uhttpd", "listen_https": ["0.0.0.0:443"], "redirect_https": "0"}},
            "firewall": {"z1": {".type": "zone", "name": "wan", "input": "REJECT"}},
        }
        self.staged = None
        self.confirmed = 0
        self.cut_off = False
        self.uploads = 0
        self.keys = "ssh-ed25519 AAAA test"
        self.denied: set = set()      # uci configs this login's ACL doesn't cover (status 6)

    def board(self):
        return {"model": "GL.iNet GL-MT3000", "board_name": "glinet,gl-mt3000", "hostname": "ap",
                "release": {"version": "24.10.1", "target": "ramips/mt7621"}}

    def call(self, session, obj, method, args):
        if obj == "session" and method == "login":
            if args.get("username") == "root" and args.get("password") == PW:
                return [0, {"ubus_rpc_session": "tok123"}]
            return [6]
        if session != "tok123":
            return [6]
        if obj == "system" and method == "board":
            return [10] if self.cut_off else [0, self.board()]
        if obj == "system" and method == "info":
            return [0, {"uptime": 3600}]
        if obj == "uci" and method == "get":
            if args["config"] in self.denied:
                return [6]
            vals = json.loads(json.dumps((self.staged or self.applied).get(args["config"], {})))
            return [0, {"values": vals}] if args["config"] in self.applied else [4]
        if obj == "uci" and method == "set":
            self.staged = self.staged or json.loads(json.dumps(self.applied))
            self.staged[args["config"]][args["section"]].update(args["values"])
            return [0]
        if obj == "uci" and method == "delete":
            self.staged = self.staged or json.loads(json.dumps(self.applied))
            self.staged[args["config"]][args["section"]].pop(args["option"], None)
            return [0]
        if obj == "uci" and method == "apply":
            self.before_apply, self.applied, self.staged = self.applied, self.staged or self.applied, None
            return [0]
        if obj == "uci" and method == "confirm":
            self.confirmed += 1
            return [0]
        if obj == "file" and method == "read":
            return [0, {"data": self.keys}]
        if obj.startswith("hostapd.") and method == "get_clients":
            return [0, {"clients": {"AA:BB:CC:DD:EE:03": {"signal": -50}}}]
        if obj == "system" and method == "validate_firmware_image":
            return [0, {"valid": True}]
        if obj == "system" and method == "sysupgrade":
            return [0]
        return [3]


def make_server(state_dir: Path, ng: FakeNetgear, ow: FakeOpenWrt):
    crt, key = server.ensure_cert(state_dir)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(n)
            if self.path == "/soap/server_sa/":
                code, fields, cookie = ng.handle(self.headers.get("SOAPAction", ""), body.decode(), self.headers.get("Cookie", ""))
                out = soap_reply(code, dict(fields)).encode()
                self.send_response(200)
                if cookie:
                    self.send_header("Set-Cookie", cookie + "; path=/")
            elif self.path == "/ubus":
                j = json.loads(body)
                if j["method"] == "list":
                    res = {"jsonrpc": "2.0", "id": j["id"], "result": {"hostapd.phy0-ap0": {}}}
                else:
                    res = {"jsonrpc": "2.0", "id": j["id"], "result": ow.call(*j["params"])}
                out = json.dumps(res).encode()
                self.send_response(200)
            elif self.path == "/cgi-bin/cgi-upload":
                ow.uploads += 1
                out = b"{}"
                self.send_response(200)
            else:
                out = b""
                self.send_response(404)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


class FakeCreds:
    """Stands in for systemd-creds: same interface, stores JSON (tests only)."""
    last_key = "host+tpm2"

    @staticmethod
    def available():
        return True

    @staticmethod
    def encrypt(name, data, out):
        out.write_text(json.dumps({"name": name, "data": data.decode()}))

    @staticmethod
    def decrypt(name, path):
        j = json.loads(path.read_text())
        if j["name"] != name:
            raise router_creds.CredError("name mismatch")
        return j["data"].encode()


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.ng, cls.ow = FakeNetgear(), FakeOpenWrt()
        cls.httpd = make_server(cls.tmp, cls.ng, cls.ow)
        cls.port = cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def setUp(self):
        self.sd = Path(tempfile.mkdtemp())
        self.p = [mock.patch.object(router_creds, "BACKEND", FakeCreds), mock.patch.object(openwrt_ubus.time, "sleep", lambda s: None),
                  mock.patch.object(router_fixes, "IS_LINUX", True)]
        for x in self.p:
            x.start()
        routers._CTX.update(cfg={"routers": {"enabled": True}}, sd=str(self.sd))
        routers.PORT_OVERRIDE["127.0.0.1"] = self.port
        router_fixes._SESS.clear()

    def tearDown(self):
        for x in self.p:
            x.stop()


# ------------------------------------------------------------------------------------------------- tests
class Creds(Base):
    def test_store_load_delete_and_name_binding(self):
        router_creds.save(self.sd, "10.0.0.1", "admin", PW, "netgear")
        self.assertEqual(router_creds.load(self.sd, "10.0.0.1")["password"], PW)
        self.assertEqual(router_creds.stored(self.sd), ["10.0.0.1"])
        (self.sd / "router-creds" / "10.0.0.2.cred").write_text((self.sd / "router-creds" / "10.0.0.1.cred").read_text())
        with self.assertRaises(router_creds.CredError):          # a file copied to another router's name is refused
            router_creds.load(self.sd, "10.0.0.2")
        self.assertTrue(router_creds.delete(self.sd, "10.0.0.1"))
        self.assertIsNone(router_creds.load(self.sd, "10.0.0.1"))

    def test_refuses_public_addresses_and_bad_kinds(self):
        with self.assertRaises(router_creds.CredError):
            router_creds.save(self.sd, "8.8.8.8", "admin", PW, "netgear")
        with self.assertRaises(router_creds.CredError):
            router_creds.save(self.sd, "10.0.0.1", "admin", PW, "cisco")

    def test_scrub(self):
        self.assertEqual(router_creds.scrub(f"login {PW} failed", PW), "login ••• failed")


class Netgear(Base):
    def client(self, pw=PW):
        return netgear_soap.Netgear("127.0.0.1", "admin", pw, port=self.port)

    def test_parsers_drop_secret_fields(self):
        f = netgear_soap.fields(f"<NewSSID>x</NewSSID><NewKey>{WIFI_KEY}</NewKey><NewWPAPassphrase>{WIFI_KEY}</NewWPAPassphrase>")
        self.assertEqual(f, {"NewSSID": "x"})
        self.assertTrue(netgear_soap.wifi_security({"NewWPAEncryptionModes": "WEP"})["weak"])
        self.assertFalse(netgear_soap.wifi_security({"NewWPAEncryptionModes": "WPA2-PSK"})["weak"])

    def test_details(self):
        d = self.client().details()
        self.assertEqual(d["info"]["model"], "R6400")
        self.assertEqual([x["mac"] for x in d["devices"]], ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"])
        self.assertTrue(d["firmware"]["update"])
        self.assertTrue(d["wifi"]["5 GHz"]["weak"])
        self.assertEqual(d["guest"]["2.4 GHz"], {"enabled": True, "ssid": "guest", "mode": "None"})
        self.assertNotIn(WIFI_KEY, json.dumps(d))

    def test_relogin_once_on_401_and_wrong_password(self):
        c = self.client()
        c.info()
        self.ng.expire_next = True
        self.assertEqual(c.info()["model"], "R6400")
        with self.assertRaises(netgear_soap.AuthError) as e:
            self.client("wrong-password-123").login()
        self.assertNotIn("wrong-password-123", str(e.exception))

    def test_certificate_pin(self):
        c = self.client()
        c.login()
        good = c.cert
        netgear_soap.Netgear("127.0.0.1", "admin", PW, pin=good, port=self.port).info()
        with self.assertRaises(netgear_soap.NetgearError) as e:
            netgear_soap.Netgear("127.0.0.1", "admin", PW, pin="0" * 64, port=self.port).login()
        self.assertIn("different certificate", str(e.exception))


class OpenWrt(Base):
    def client(self):
        return openwrt_ubus.OpenWrt("127.0.0.1", "root", PW, port=self.port)

    def test_details_and_summary(self):
        d = self.client().details({"stable_version": "24.10.4", "versions_list": ["24.10.4", "24.10.3", "23.05.5"]})
        self.assertEqual(d["board_name"], "glinet,gl-mt3000")
        self.assertTrue(d["upnp"]["on"])
        self.assertEqual(d["wps"], ["default_radio0"])
        self.assertTrue(list(d["wifi"].values())[0]["weak"])
        self.assertEqual(d["firmware"], {"current": "24.10.1", "latest": "24.10.4", "update": True, "new_series": None})
        self.assertEqual(d["devices"][0]["mac"], "aa:bb:cc:dd:ee:03")
        self.assertNotIn(WIFI_KEY, json.dumps(d))

    def test_config_the_login_may_not_read_is_unknown_not_a_failure(self):
        # Real case: root on an access point without luci-app-upnp etc. is refused `uci get upnpd` (status 6).
        self.ow.denied = {"upnpd", "uhttpd", "dropbear"}
        try:
            d = self.client().details()
            self.assertEqual(d["unreadable"], ["dropbear", "uhttpd", "upnpd"])
            self.assertIsNone(d["upnp"]["on"])
            self.assertIsNone(d["upnp"]["installed"])
            self.assertIsNone(d["https_redirect"])
            self.assertIsNone(d["ssh"])
            self.assertTrue(list(d["wifi"].values())[0]["weak"])        # readable configs still checked
            issues, _ = routers.detail_issues({"details": d}, {}, [], 0)
            ids = {i["id"] for i in issues}
            self.assertIn("openwrt_unreadable", ids)
            self.assertFalse(ids & {"upnp_on", "admin_no_https_redirect"} or any(i.startswith("ssh_password") for i in ids))
            self.assertIn("rpcd/acl.d", next(i["fix"] for i in issues if i["id"] == "openwrt_unreadable"))
        finally:
            self.ow.denied = set()

    def test_permission_error_names_the_call(self):
        self.ow.denied = {"upnpd"}
        try:
            with self.assertRaises(openwrt_ubus.PermissionDenied) as e:
                self.client().call("uci", "get", {"config": "upnpd"})
            self.assertIn("uci.get upnpd: permission denied", str(e.exception))
        finally:
            self.ow.denied = set()

    def test_pick_version_same_series_only(self):
        v = openwrt_ubus.pick_version("23.05.3", {"stable_version": "24.10.4", "versions_list": ["24.10.4", "23.05.5"]})
        self.assertEqual((v["latest"], v["update"], v["new_series"]), ("23.05.5", True, "24.10.4"))
        v = openwrt_ubus.pick_version("24.10.4", {"stable_version": "24.10.4"})
        self.assertFalse(v["update"])

    def test_pick_image(self):
        prof = {"profiles": {"glinet_gl-mt3000": {"supported_devices": ["glinet,gl-mt3000"], "images": [
            {"type": "factory", "name": "f.bin", "sha256": "a" * 64},
            {"type": "sysupgrade", "name": "openwrt-sysupgrade.bin", "sha256": "b" * 64}]}}}
        self.assertEqual(openwrt_ubus.pick_image(prof, "glinet,gl-mt3000")["name"], "openwrt-sysupgrade.bin")
        with self.assertRaises(openwrt_ubus.OpenWrtError):
            openwrt_ubus.pick_image(prof, "other,board")

    def test_apply_confirms_only_after_verify(self):
        c = self.client()
        n = self.ow.confirmed
        c.apply_uci([("upnpd", "config", {"enabled": "0"})], verify=lambda: True)
        self.assertEqual(self.ow.confirmed, n + 1)
        with self.assertRaises(openwrt_ubus.OpenWrtError):
            c.apply_uci([("upnpd", "config", {"enabled": "1"})], verify=lambda: False)
        self.assertEqual(self.ow.confirmed, n + 1)            # not confirmed: OpenWrt rolls back by itself

    def test_firmware_sha_mismatch_uploads_nothing(self):
        c = self.client()
        c.login()
        plan = {"url": f"{openwrt_ubus.DOWNLOADS}/releases/24.10.4/targets/x/img.bin", "sha256": "c" * 64,
                "sums_url": f"{openwrt_ubus.DOWNLOADS}/releases/24.10.4/targets/x/sha256sums", "to": "24.10.4"}
        fetched = {plan["sums_url"]: f"{'c' * 64} *img.bin\n".encode(), plan["url"]: b"tampered image"}
        before = self.ow.uploads
        with mock.patch.object(openwrt_ubus, "_fetch", lambda url, limit: fetched[url]):
            with self.assertRaises(openwrt_ubus.OpenWrtError) as e:
                c.firmware_update(plan)
        self.assertIn("doesn't match", str(e.exception))
        self.assertEqual(self.ow.uploads, before)

    def test_fetch_only_from_openwrt(self):
        with self.assertRaises(openwrt_ubus.OpenWrtError):
            openwrt_ubus._fetch("https://evil.example/img.bin", 10)


class Issues(unittest.TestCase):
    def test_detail_issues_and_new_devices(self):
        r = {"ip": "10.0.0.1", "details": {"kind": "netgear", "firmware": {"current": "1", "latest": "2", "update": True},
                                           "wifi": {"5 GHz": {"mode": "WPA-PSK", "weak": True, "enabled": True}},
                                           "guest": {"2.4 GHz": {"enabled": True, "mode": "None"}},
                                           "devices": [{"mac": "aa:aa:aa:aa:aa:01"}, {"mac": "aa:aa:aa:aa:aa:02", "name": "laptop"}]}}
        iss, devs = routers.detail_issues(r, {}, [], 1000.0)
        ids = sorted(i["id"].split(":")[0] for i in iss)
        self.assertEqual(ids, ["firmware_update", "guest_open", "netgear_manual", "wifi_weak"])   # first scan: devices baselined
        r["details"]["devices"].append({"mac": "aa:aa:aa:aa:aa:03", "name": "unknown-thing"})
        iss, devs2 = routers.detail_issues(r, {"devices": devs}, ["aa:aa:aa:aa:aa:04"], 2000.0)
        self.assertEqual([i["id"] for i in iss if i["id"].startswith("new_device")], ["new_device:aa:aa:aa:aa:aa:03"])
        r["details"]["devices"].append({"mac": "aa:aa:aa:aa:aa:04"})
        iss, _ = routers.detail_issues(r, {"devices": devs2}, ["aa:aa:aa:aa:aa:04"], 3000.0)
        self.assertFalse([i for i in iss if i["id"].startswith("new_device")])               # known devices stay quiet


class Fixes(Base):
    def login(self, kind):
        router_creds.save(self.sd, "127.0.0.1", "root" if kind == "openwrt" else "admin", PW, kind)

    def test_openwrt_fixes_plan_apply_verify_revert(self):
        self.login("openwrt")
        ps = fixes.plans()
        for fid in ("router_openwrt_upnp_off", "router_openwrt_wps_off", "router_openwrt_https_admin",
                    "router_openwrt_ssh_keys_only", "router_wifi_strong_security"):
            self.assertIn(fid, ps)
        self.assertNotIn("router_guest_wifi_off", ps)
        from aegida_agent.actions import ActionEngine
        eng = ActionEngine(self.sd)
        rec = eng.apply_fix("router_openwrt_upnp_off", ps["router_openwrt_upnp_off"]["params"])
        self.assertTrue(rec["verified"])
        self.assertEqual(self.ow.applied["upnpd"]["config"]["enabled"], "0")
        eng.revert_fix(rec["rid"])
        self.assertEqual(self.ow.applied["upnpd"]["config"]["enabled"], "1")

    def test_refuses_when_router_changed_since_approval(self):
        self.login("openwrt")
        from aegida_agent.actions import ActionEngine, ActionError
        with self.assertRaises(ActionError):
            ActionEngine(self.sd).apply_fix("router_openwrt_wps_off", {"routers": {"127.0.0.1": [["wireless", "other", {"x": "0"}]]}})

    def test_ssh_keys_only_needs_a_key(self):
        self.login("openwrt")
        self.ow.keys = ""
        try:
            self.assertNotIn("router_openwrt_ssh_keys_only", fixes.plans())
        finally:
            self.ow.keys = "ssh-ed25519 AAAA test"

    def test_netgear_guest_off_and_firmware_confirm_word(self):
        self.login("netgear")
        self.ng.guest24 = True
        ps = fixes.plans()
        self.assertIn("router_guest_wifi_off", ps)
        fw = ps["router_firmware_update_netgear"]
        self.assertEqual(fw["confirm_word"], "R6400")
        self.assertFalse(fixes.FIXES["router_firmware_update_netgear"].reversible)
        from aegida_agent.actions import ActionEngine
        eng = ActionEngine(self.sd)
        rec = eng.apply_fix("router_guest_wifi_off", ps["router_guest_wifi_off"]["params"])
        self.assertFalse(self.ng.guest24)
        eng.revert_fix(rec["rid"])
        self.assertTrue(self.ng.guest24)

    def test_firmware_preflight_refuses_second_update_in_a_day(self):
        self.login("netgear")
        (self.sd / router_fixes.LOCK).write_text(json.dumps({"10.0.0.9": {"state": "done", "at": __import__("time").time() - 3600}}))
        from aegida_agent.actions import ActionEngine, ActionError
        ps = fixes.plans()
        with self.assertRaises(ActionError) as e:      # the 24-hour rule refuses before any network check
            ActionEngine(self.sd).apply_fix("router_firmware_update_netgear", ps["router_firmware_update_netgear"]["params"])
        self.assertIn("last 24 hours", str(e.exception))
        self.assertFalse(self.ng.firmware_started)

    def test_password_never_in_outputs(self):
        self.login("netgear")
        r = {"ip": "127.0.0.1"}
        routers._sign_in(r, self.sd, {})
        rs, _ = routers.assess([r], {}, 1000.0)
        out = json.dumps(r) + json.dumps([f.to_dict() for f in routers.findings({"routers": rs})]) + json.dumps(fixes.plans())
        self.assertTrue(r["signed_in"])
        self.assertNotIn(PW, out)
        self.assertNotIn(WIFI_KEY, out)


class Console(unittest.TestCase):
    def test_network_view_attaches_fixes(self):
        hosts = [{"agent_id": "a1", "hostname": "srv-01", "at": 1, "inventory": {"routers": [{"ip": "10.0.0.1", "role": "main"}],
                                                                                 "router_stats": {"gateway": "10.0.0.1"}}}]
        fx = [{"id": "f1", "title": "Turn off UPnP", "evidence": {"fix_plan": {"params": {"routers": {"10.0.0.1": []}}}}},
              {"id": "f2", "title": "Other", "evidence": {"fix_plan": {"params": {"routers": {"10.0.0.9": []}}}}}]
        v = server.network_view(hosts, fx)
        self.assertEqual([f["id"] for f in v["routers"][0]["fixes"]], ["f1"])
        self.assertEqual(v["routers"][0]["agent_id"], "a1")


if __name__ == "__main__":
    unittest.main()
