"""Network AI discovery: target selection, fingerprints, and a live scan against stand-ins on 127.0.0.1."""
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegida_agent import ai_netscan as ns  # noqa: E402


class Targets(unittest.TestCase):
    IFACES = [{"name": "en0", "ip": "192.168.1.10", "netmask": "255.255.255.0"},
              {"name": "lo0", "ip": "127.0.0.1", "netmask": "255.0.0.0"},
              {"name": "docker0", "ip": "172.17.0.1", "netmask": "255.255.0.0"},
              {"name": "utun3", "ip": "100.101.1.2", "netmask": "255.255.255.255"},
              {"name": "en1", "ip": "8.8.4.4", "netmask": "255.255.255.0"}]

    def test_own_lan_only(self):
        hosts, notes = ns.targets(self.IFACES, [], {})
        ips = {h["ip"] for h in hosts}
        self.assertEqual(len(hosts), 253)                    # 254 hosts in the /24, minus this host
        self.assertNotIn("192.168.1.10", ips)
        self.assertFalse(any(i.startswith(("172.17.", "127.", "8.8.", "100.")) for i in ips))

    def test_big_network_clipped(self):
        hosts, notes = ns.targets([{"name": "eth0", "ip": "10.0.5.7", "netmask": "255.255.0.0"}], [], {})
        self.assertEqual(len(hosts), 253)
        self.assertTrue(all(h["ip"].startswith("10.0.5.") for h in hosts))
        self.assertIn("bigger than /24", notes[0])

    def test_tailnet_peers_only(self):
        peers = [{"ip": "100.70.1.1", "name": "box.ts.net"}, {"ip": "100.101.1.2", "name": "me"},
                 {"ip": "1.2.3.4", "name": "public"}, {"ip": "fd7a::1", "name": "v6"}]
        hosts, _ = ns.targets(self.IFACES, peers, {"lan": False})
        self.assertEqual([(h["ip"], h["scope"]) for h in hosts], [("100.70.1.1", "tailnet")])

    def test_max_hosts(self):
        hosts, notes = ns.targets(self.IFACES, [], {"max_hosts": 10})
        self.assertEqual(len(hosts), 10)
        self.assertTrue(any("max_hosts" in n for n in notes))

    def test_off_by_default(self):
        self.assertFalse(ns.config({})["enabled"])
        self.assertEqual(ns.config({"ai_netscan": {"rate": 9999}})["rate"], 200)


class LiveConfig(unittest.TestCase):
    def test_scan_reads_enable_without_restart(self):
        import tempfile
        from unittest import mock
        from aegida_agent import cli
        d = Path(tempfile.mkdtemp())
        (d / "agent.json").write_text(json.dumps({"ai_netscan": {"enabled": True}}))
        seen = {}

        def fake_run_all(cfg, only, deep):
            seen["cfg"] = cfg
            return [], {}
        with mock.patch.object(cli, "run_all", fake_run_all):
            cli.do_scan(d, {"ai_netscan": {"enabled": False}, "scan_interval_min": 360}, only=("x",))
        self.assertTrue(seen["cfg"]["ai_netscan"]["enabled"])
        self.assertEqual(seen["cfg"]["scan_interval_min"], 360)

    def test_scan_drops_inventory_built_before_network_results(self):
        import tempfile
        from unittest import mock
        from aegida_agent import agent_inventory, cli
        agent_inventory._LAST.update(ts=9e18, inv={"stale": True})
        with mock.patch.object(cli, "run_all", lambda cfg, only, deep: ([], {})):
            cli.do_scan(Path(tempfile.mkdtemp()), {}, only=("x",))
        self.assertIsNone(agent_inventory._LAST["inv"])


class Fingerprint(unittest.TestCase):
    def test_ollama(self):
        fp = ns.fingerprint(11434, {"/api/tags": (200, {}, b'{"models":[{"name":"llama3:8b"}]}')})
        self.assertEqual((fp["product"], fp["auth"], fp["models"]), ("Ollama", "none", ["llama3:8b"]))

    def test_openai_open_and_locked(self):
        fp = ns.fingerprint(8000, {"/v1/models": (200, {}, b'{"data":[{"id":"qwen"}]}')})
        self.assertEqual((fp["product"], fp["auth"]), ("OpenAI-compatible API", "none"))
        fp = ns.fingerprint(4000, {"/v1/models": (401, {}, b"")})
        self.assertEqual(fp["auth"], "login")

    def test_web_ui_title(self):
        fp = ns.fingerprint(3000, {"/": (200, {}, b"<html><title>Open WebUI</title></html>")})
        self.assertEqual(fp["product"], "Open WebUI")

    def test_mcp(self):
        fp = ns.fingerprint(8080, {"/mcp": (200, {"Content-Type": "text/event-stream"}, b"")})
        self.assertEqual(fp["product"], "MCP server (HTTP)")

    def test_unrelated_web_server(self):
        self.assertIsNone(ns.fingerprint(8080, {"/": (200, {}, b"<title>Router admin</title>"),
                                                "/v1/models": (404, {}, b"")}))

    def test_findings(self):
        res = {"services": [
            {"ip": "10.0.0.5", "port": 11434, "scope": "lan", "product": "Ollama", "auth": "none", "models": ["a"]},
            {"ip": "10.0.0.6", "port": 3000, "scope": "lan", "product": "ComfyUI", "auth": "none"},
            {"ip": "10.0.0.7", "port": 4000, "scope": "lan", "product": "LiteLLM", "auth": "login"}]}
        fs = {f.key: f.severity for f in ns.findings(res)}
        self.assertEqual(fs, {"open_model_api:10.0.0.5:11434": "high", "ai_service:10.0.0.6:3000": "medium"})


class _Ollama(BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        _Ollama.seen.append((self.command, self.path))
        if self.path == "/api/tags":
            body = json.dumps({"models": [{"name": "tiny:1b"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):            # the scanner must never send one
        _Ollama.seen.append(("POST", self.path))
        self.send_response(405)
        self.end_headers()

    def log_message(self, *a):
        pass


class LiveScan(unittest.TestCase):
    def test_scan_localhost_stand_in(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Ollama)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            res = ns.scan({"ai_netscan": {"enabled": True}}, hosts=[{"ip": "127.0.0.1", "scope": "lan", "name": "x"}],
                          ports=[port, 1])
        finally:
            srv.shutdown()
        self.assertEqual(len(res["services"]), 1)
        s = res["services"][0]
        self.assertEqual((s["product"], s["port"], s["models"]), ("Ollama", port, ["tiny:1b"]))
        self.assertTrue(all(m == "GET" for m, _ in _Ollama.seen))
        self.assertEqual(ns.last(), res)


if __name__ == "__main__":
    unittest.main()
