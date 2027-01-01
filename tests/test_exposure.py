"""Exposure (Funnel/Serve), Docker, and Caddy/Coraza log tests with made-up data."""
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegida_agent.collectors import auth, docker, exposure


class ServeConfig(unittest.TestCase):
    def test_funnel_http_proxy(self):
        cfg = {"TCP": {"443": {"HTTPS": True}},
               "Web": {"app-one.example.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8001"}}}},
               "AllowFunnel": {"app-one.example.ts.net:443": True}}
        eps = exposure.parse_serve_config(cfg, "app-one.example.ts.net.")
        self.assertEqual(eps, [{"url": "https://app-one.example.ts.net", "target": "http://127.0.0.1:8001",
                                "public": True, "kind": "https"}])

    def test_tailnet_only_and_non_default_port(self):
        cfg = {"TCP": {"8443": {"HTTPS": True}},
               "Web": {"macbook-pro.example.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8002"}}}}}
        eps = exposure.parse_serve_config(cfg, "macbook-pro.example.ts.net")
        self.assertEqual(eps[0]["url"], "https://macbook-pro.example.ts.net:8443")
        self.assertFalse(eps[0]["public"])

    def test_tcp_forward_with_proxy_protocol(self):
        cfg = {"TCP": {"443": {"TCPForward": "127.0.0.1:9443", "TerminateTLS": "app-two.example.ts.net",
                               "ProxyProtocol": 2},
                       "11434": {"TCPForward": "localhost:11434"}},
               "AllowFunnel": {"app-two.example.ts.net:443": True}}
        eps = {e["url"]: e for e in exposure.parse_serve_config(cfg, "app-two.example.ts.net")}
        pub = eps["tcp://app-two.example.ts.net:443"]
        self.assertTrue(pub["public"])
        self.assertEqual(pub["proxy_protocol"], 2)
        self.assertFalse(eps["tcp://app-two.example.ts.net:11434"]["public"])

    def test_target_port(self):
        self.assertEqual(exposure._target_port("http://127.0.0.1:8001"), ("127.0.0.1", 8001))
        self.assertEqual(exposure._target_port("tcp://localhost:11434"), ("localhost", 11434))
        self.assertEqual(exposure._target_port("localhost:11434"), ("localhost", 11434))
        self.assertEqual(exposure._target_port("https+insecure://127.0.0.1:8443/x"), ("127.0.0.1", 8443))
        self.assertIsNone(exposure._target_port("text"))

    def test_collect_flags_dead_and_duplicate(self):
        eps = [
            {"url": "https://srv-01.example.ts.net:8443", "target": "http://127.0.0.1:8002", "public": True,
             "kind": "https", "node": "srv-01", "via": "host"},
            {"url": "https://app-two.example.ts.net", "target": "http://127.0.0.1:8002", "public": True,
             "kind": "https", "node": "app-two", "via": "container app-two-ts"},
            {"url": "https://srv-01.example.ts.net", "target": "http://127.0.0.1:5001", "public": True,
             "kind": "https", "node": "srv-01", "via": "host"},
            {"url": "https://app-five.example.ts.net", "target": "http://127.0.0.1:8787", "public": False,
             "kind": "https", "node": "app-five", "via": "socket /run/tailscale-five/tailscaled.sock"},
        ]
        with mock.patch.object(exposure, "endpoints", lambda max_age=60: eps), \
                mock.patch.object(exposure, "_listening_ports", lambda: {8002: "python", 8787: "python3"}):
            fs = {f.key: f for f in exposure.collect()}
        self.assertEqual(fs["dead_public:https://srv-01.example.ts.net"].severity, "medium")
        self.assertEqual(fs["dup_public:127.0.0.1:8002"].severity, "low")
        self.assertEqual(len(fs["dup_public:127.0.0.1:8002"].evidence["urls"]), 2)
        self.assertEqual(fs["tailnet:https://app-five.example.ts.net"].severity, "info")
        self.assertEqual(fs["public:https://app-two.example.ts.net"].evidence["target_process"], "python")

    def test_public_local_ports(self):
        eps = [{"url": "u1", "target": "http://127.0.0.1:8001", "public": True},
               {"url": "u2", "target": "http://127.0.0.1:5001", "public": False},
               {"url": "u3", "target": "http://10.0.0.5:80", "public": True}]
        with mock.patch.object(exposure, "endpoints", lambda max_age=60: eps):
            self.assertEqual(exposure.public_local_ports(), {8001})


class Docker(unittest.TestCase):
    def c(self, name, image, **hc):
        env = hc.pop("env", [])
        mounts = hc.pop("mounts", [])
        return {"Name": "/" + name, "Config": {"Image": image, "Env": env}, "HostConfig": hc, "Mounts": mounts}

    def test_server_like_set(self):
        data = [
            self.c("app-one-ts", "tailscale/tailscale:v1.104.4", NetworkMode="host", env=["TS_USERSPACE=true"]),
            self.c("pihole", "pihole/pihole:latest", NetworkMode="host"),
            self.c("open-webui", "ghcr.io/open-webui/open-webui:main", NetworkMode="host"),
            self.c("app-six-redis-1", "redis:alpine", NetworkMode="app-six_default"),
            self.c("bad", "evil/thing", Privileged=True, CapAdd=["SYS_ADMIN"],
                   PortBindings={"8080/tcp": [{"HostIp": "", "HostPort": "8080"}]},
                   mounts=[{"Source": "/var/run/docker.sock", "RW": True}]),
            self.c("safe-pub", "nginx:1.27", PortBindings={"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8088"}]}),
        ]
        fs = {f.key: f for f in docker.analyze(data)}
        self.assertIn("hostnet:app-one-ts", fs)
        self.assertNotIn("floating_tag:app-one-ts", fs, "pinned v1.104.4 is fine")
        self.assertIn("floating_tag:pihole", fs)
        self.assertIn("floating_tag:open-webui", fs)
        self.assertNotIn("floating_tag:app-six-redis-1", fs, "alpine is a variant tag, not :latest")
        self.assertEqual(fs["privileged:bad"].severity, "high")
        self.assertEqual(fs["docker_sock:bad"].severity, "high")
        self.assertEqual(fs["published:bad:8080/tcp:8080"].severity, "medium")
        self.assertIn("caps:bad", fs)
        self.assertIn("floating_tag:bad", fs, "no tag at all = latest")
        self.assertFalse(any(k.startswith("published:safe-pub") for k in fs), "127.0.0.1 binding is fine")


class WebLogs(unittest.TestCase):
    def test_caddy_json_access_log(self):
        ip = "203.0.113.50"
        lines = [json.dumps({"request": {"client_ip": ip, "remote_ip": "127.0.0.1", "method": "GET",
                                         "uri": f"/x{i}", "proto": "HTTP/1.1"}, "status": 404}) for i in range(55)]
        lines.append(json.dumps({"request": {"client_ip": ip, "method": "GET", "uri": "/.env", "proto": "HTTP/1.1"},
                                 "status": 404}))
        lines.append(json.dumps({"request": {"client_ip": ip, "method": "GET", "uri": "/.git/config",
                                             "proto": "HTTP/1.1"}, "status": 404}))
        out = auth.analyze_web(lines)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].evidence["ip"], ip, "must use the real client IP, not the proxy's 127.0.0.1")

    def test_coraza_audit_log(self):
        def tx(ip, uri, rules, interrupted=False):
            return json.dumps({"transaction": {"client_ip": ip, "request": {"uri": uri}, "is_interrupted": interrupted},
                               "messages": [{"message": m, "data": {"id": i, "msg": m}} for i, m in rules]})
        lines = [tx("198.51.100.9", "/?q=<script>", [(941100, "XSS Attack Detected via libinjection"),
                                                      (949110, "Inbound Anomaly Score Exceeded")]) for _ in range(6)]
        lines.append(tx("192.0.2.1", "/search?q=select", [(942100, "SQL Injection Attack Detected via libinjection")]))
        fs = {f.key: f for f in auth.analyze_waf(lines)}
        self.assertEqual(fs["waf:198.51.100.9"].severity, "high")
        self.assertEqual(fs["waf:198.51.100.9"].evidence["would_block_or_blocked"], 6)
        self.assertTrue(fs["waf:198.51.100.9"].evidence["rules"][0].startswith("6x XSS"))
        self.assertEqual(fs["waf:192.0.2.1"].severity, "low")

    def test_real_coraza_message_format(self):
        """Shape seen on srv-01: data is null, id/msg live inside the message text."""
        def m(rid, text):
            return {"message": f'Coraza: Warning. {text} [file "x.conf"] [line "1"] [id "{rid}"] [rev ""] '
                               f'[msg "{text}"] [data ""] [severity "critical"] [ver "OWASP_CRS/4.25.0"]',
                    "data": None}
        line = json.dumps({"transaction": {"client_ip": "203.0.113.9",
                                           "request": {"uri": "/?q=%3Cscript%3Ealert(1)%3C/script%3E"}},
                           "messages": [m(941100, "XSS Attack Detected via libinjection"),
                                        m(949110, "Inbound Anomaly Score Exceeded (Total Score: 20)")]})
        f = auth.analyze_waf([line])[0]
        self.assertEqual(f.evidence["would_block_or_blocked"], 1)
        self.assertEqual(f.evidence["rules"], ["1x XSS Attack Detected via libinjection (941100)"])

    def test_error_message_field_and_status_only_entries(self):
        line = json.dumps({"transaction": {"client_ip": "100.64.0.10", "request": {"uri": "/x"}},
                           "messages": [{"actionset": "", "message": "", "data": None,
                                         "error_message": '[client "100.64.0.10"] Coraza: Warning. Finds basic '
                                                          'MongoDB SQL injection attempts [file "f"] [line "9"] '
                                                          '[id "942290"] [msg "Finds basic MongoDB SQL injection attempts"]'}]})
        noise = json.dumps({"transaction": {"client_ip": "9.9.9.9", "request": {"uri": "/missing"}}, "messages": []})
        fs = {f.key: f for f in auth.analyze_waf([line, noise])}
        self.assertNotIn("waf:9.9.9.9", fs, "a status-only audit entry is not a WAF hit")
        self.assertEqual(fs["waf:100.64.0.10"].evidence["rules"], ["1x Finds basic MongoDB SQL injection attempts (942290)"])

    def test_glob_reading(self):
        import tempfile
        d = Path(tempfile.mkdtemp())
        (d / "blog.log").write_text('{"request":{"client_ip":"1.2.3.4","method":"GET","uri":"/"},"status":200}\n')
        (d / "ol.log").write_text('{"request":{"client_ip":"5.6.7.8","method":"GET","uri":"/"},"status":200}\n')
        self.assertEqual(len(auth._read_web_logs([str(d / "*.log")])), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class Discovery(unittest.TestCase):
    """Fake `tailscale` and `docker` binaries on PATH, for a made-up server."""

    def test_finds_host_and_sidecars(self):
        import os
        import stat
        import tempfile
        d = Path(tempfile.mkdtemp())
        host_cfg = {"TCP": {"8443": {"HTTPS": True}},
                    "Web": {"srv-01.example.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8002"}}}},
                    "AllowFunnel": {"srv-01.example.ts.net:8443": True}}
        side_cfg = {"TCP": {"443": {"HTTPS": True}},
                    "Web": {"app-one.example.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8001"}}}},
                    "AllowFunnel": {"app-one.example.ts.net:443": True}}
        (d / "host.json").write_text(json.dumps(host_cfg))
        (d / "side.json").write_text(json.dumps(side_cfg))
        ts = d / "tailscale"
        ts.write_text(f"""#!/bin/sh
case "$*" in
  *"serve status --json"*) cat {d}/host.json ;;
  *"status --json"*) echo '{{"Self":{{"DNSName":"srv-01.example.ts.net."}}}}' ;;
esac
""")
        dk = d / "docker"
        dk.write_text(f"""#!/bin/sh
if [ "$1" = ps ]; then printf 'app-one-ts\\ttailscale/tailscale:v1.104.4\\npihole\\tpihole/pihole:latest\\n'; exit 0; fi
if [ "$1" = exec ]; then
  case "$*" in
    *"serve status --json"*) cat {d}/side.json ;;
    *"status --json"*) echo '{{"Self":{{"DNSName":"app-one.example.ts.net."}}}}' ;;
  esac
fi
""")
        for f in (ts, dk):
            f.chmod(f.stat().st_mode | stat.S_IEXEC)
        old = os.environ["PATH"]
        os.environ["PATH"] = f"{d}:{old}"
        try:
            with mock.patch.object(exposure, "TS_CANDIDATES", ["tailscale"]):
                exposure._CACHE.update(ts=0.0, endpoints=None)
                eps = exposure.endpoints(max_age=0)
        finally:
            os.environ["PATH"] = old
        by_node = {e["node"]: e for e in eps}
        self.assertEqual(set(by_node), {"srv-01", "app-one"}, "pihole is not a tailscale container")
        self.assertEqual(by_node["app-one"]["via"], "container app-one-ts")
        self.assertTrue(by_node["srv-01"]["public"])
        self.assertEqual(by_node["srv-01"]["url"], "https://srv-01.example.ts.net:8443")
