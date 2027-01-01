import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aegida_agent.collectors.ai_guard import _identify

class T(unittest.TestCase):
    def test_open_webui_html_is_not_llamacpp(self):
        r = ("HTTP/1.1 200 OK\r\nserver: uvicorn\r\ncontent-type: text/html; charset=utf-8\r\n\r\n"
             "<!doctype html><html><head><title>Open WebUI</title>")
        self.assertEqual(_identify(r, "llama.cpp server"), ("Open WebUI", "app"))
    def test_generic_html(self):
        r = "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\n\r\n<html><title>x</title>"
        self.assertEqual(_identify(r, "llama.cpp server"), ("web app", "app"))
    def test_real_llamacpp(self):
        r = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"object":"list","data":[{"id":"m"}]}'
        self.assertEqual(_identify(r, "llama.cpp server"), ("llama.cpp server", "model"))
    def test_json_without_models(self):
        r = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":true}'
        self.assertEqual(_identify(r, "llama.cpp server")[1], "app")

if __name__ == "__main__":
    unittest.main()
