"""Routers, watch-only: parsers, assessment against the last scan, findings, console view and search."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegida_agent import routers as rt  # noqa: E402
from aegida_console import search, server  # noqa: E402

CURRENTSETTING = "Firmware=V1.0.1.2\r\n\r\nRegionTag=R6400_NA\r\n\r\nRegion=us\r\nModel=R6400\r\nInternetConnectionStatus=Up\r\nSOAPVersion=3.84\r\n"
DAY = 86400


def main_router(**kw):
    return {"ip": "10.0.0.1", "vendor": "Netgear", "model": "R6400", "firmware": "V1.0.1.2", "os": "Netgear firmware",
            "internet": "Up", "role": "main", "upnp": False, "http_admin": False, "https_admin": True, **kw}


class Parse(unittest.TestCase):
    def test_currentsetting(self):
        p = rt.parse_currentsetting(CURRENTSETTING)
        self.assertEqual((p["model"], p["firmware"], p["internet"]), ("R6400", "V1.0.1.2", "Up"))
        self.assertIsNone(rt.parse_currentsetting("<html>not found</html>"))
        self.assertIsNone(rt.parse_currentsetting("Model=X"))          # needs firmware too

    def test_classify_page(self):
        self.assertEqual(rt.classify_page(200, {}, b'<meta http-equiv="refresh" content="0; URL=cgi-bin/luci/" />')["os"], "OpenWrt")
        self.assertEqual(rt.classify_page(401, {"WWW-Authenticate": 'Basic realm="NETGEAR R6400"'}, b"")["vendor"], "Netgear")
        self.assertEqual(rt.classify_page(401, {"WWW-Authenticate": 'Basic realm=""'}, b"")["os"], "router admin page")
        self.assertIsNone(rt.classify_page(200, {}, b"<title>My blog</title>"))


class Assess(unittest.TestCase):
    def ids(self, r):
        return sorted(i["id"] for i in r["issues"])

    def test_first_scan_flags_settings_only(self):
        rs, state = rt.assess([main_router(upnp=True, http_admin=True, https_admin=False)], {}, 1000 * DAY)
        self.assertEqual(self.ids(rs[0]), ["http_admin", "upnp"])
        self.assertEqual(state["10.0.0.1"]["firmware"], "V1.0.1.2")

    def test_new_router_and_firmware_change(self):
        _, s1 = rt.assess([main_router()], {}, 1000 * DAY)
        ap = {"ip": "10.0.0.250", "os": "OpenWrt", "role": "access point", "https_admin": True}
        rs, s2 = rt.assess([main_router(firmware="V1.2.15.0"), ap], s1, 1001 * DAY)
        self.assertEqual(self.ids(rs[0]), ["firmware_changed"])
        self.assertEqual(self.ids(rs[1]), ["new"])
        rs, _ = rt.assess([main_router(firmware="V1.2.15.0"), ap], s2, 1002 * DAY)
        self.assertEqual([self.ids(r) for r in rs], [[], []])              # nothing new the next time

    def test_stale_firmware_and_offline(self):
        _, s1 = rt.assess([main_router()], {}, 1000 * DAY)
        rs, _ = rt.assess([main_router(internet="Down")], s1, 1200 * DAY, stale_days=180)
        self.assertEqual(self.ids(rs[0]), ["firmware_stale", "offline"])

    def test_flapping_router_is_not_new_again(self):
        ap = {"ip": "10.0.0.250", "os": "OpenWrt", "role": "access point"}
        _, s1 = rt.assess([main_router(), ap], {}, 1000 * DAY)
        _, s2 = rt.assess([main_router()], s1, 1001 * DAY)                   # missed one scan
        rs, _ = rt.assess([main_router(), ap], s2, 1002 * DAY)
        self.assertEqual(rs[1]["issues"], [])

    def test_findings(self):
        rs, _ = rt.assess([main_router(upnp=True)], {}, 1000 * DAY)
        fs = rt.findings({"routers": rs})
        self.assertEqual([(f.category, f.key, f.severity) for f in fs], [("router", "router_upnp:10.0.0.1", "medium")])
        self.assertIn("fix", fs[0].evidence)

    def test_unknown_upnp_is_not_flagged(self):
        rs, _ = rt.assess([main_router(upnp=None)], {}, 1000 * DAY)
        self.assertEqual(rs[0]["issues"], [])

    def test_off_by_default(self):
        self.assertFalse(rt.config({})["enabled"])


class Console(unittest.TestCase):
    HOSTS = [{"agent_id": "a", "hostname": "mac", "at": 100, "inventory": {"routers": [main_router(upnp=True, issues=[])]}},
             {"agent_id": "b", "hostname": "srv-01", "at": 200, "inventory": {
                 "routers": [main_router(upnp=True, issues=[]), {"ip": "10.0.0.250", "os": "OpenWrt", "role": "access point"}],
                 "router_stats": {"gateway": "10.0.0.1"}}}]

    def test_network_view_dedupes(self):
        v = server.network_view(self.HOSTS)
        self.assertEqual([r["ip"] for r in v["routers"]], ["10.0.0.1", "10.0.0.250"])
        self.assertEqual(v["routers"][0]["seen_by"], "srv-01")               # freshest report wins
        self.assertEqual(v["watching"], ["srv-01"])

    def test_search(self):
        idx = search.build_index(self.HOSTS, [])
        g = search.search(idx, "kind:router")["groups"]
        self.assertEqual(len(g["router"]), 2)
        self.assertEqual(len(search.search(idx, "openwrt")["groups"]["router"]), 1)


if __name__ == "__main__":
    unittest.main()
