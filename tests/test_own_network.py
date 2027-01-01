import unittest
from aegida_agent.collectors.auth import is_own_ip, analyze_web


def line(ip, path, status=404):
    return f'{ip} - - [10/Dec/2026:22:00:00 -0600] "GET {path} HTTP/1.1" {status} 0 "-" "curl/8.0"'


class OwnNetwork(unittest.TestCase):
    def test_ranges(self):
        for ip in ("100.64.0.10", "100.64.0.20", "192.168.1.49", "192.168.1.5", "172.20.0.1", "fd7a:115c:a1e0::1"):
            self.assertTrue(is_own_ip(ip), ip)
        for ip in ("172.32.0.1", "8.8.8.8", "203.0.113.55", "198.51.100.54", "not-an-ip"):
            self.assertFalse(is_own_ip(ip), ip)

    def test_tailnet_scan_is_info_but_visible(self):
        lines = [line("100.64.0.10", "/../../etc/passwd")] + [line("100.64.0.10", f"/x{i}") for i in range(60)]
        f = [x for x in analyze_web(lines) if x.key == "web_scan:100.64.0.10"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "info")
        self.assertTrue(f[0].evidence["own_network"])

    def test_public_scan_unchanged(self):
        lines = [line("203.0.113.55", "/../../etc/passwd")] + [line("203.0.113.55", f"/x{i}") for i in range(60)]
        f = [x for x in analyze_web(lines) if x.key == "web_scan:203.0.113.55"]
        self.assertEqual(f[0].severity, "high")


if __name__ == "__main__":
    unittest.main()
