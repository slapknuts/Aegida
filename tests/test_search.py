"""Console search over a fixed index."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegida_console import search  # noqa: E402

HOSTS = [{"agent_id": "a1", "hostname": "srv-01", "inventory": {
    "agents": [
        {"id": "x1", "name": "Ollama", "kind": "model_server", "running": True, "auth": "none",
         "memory": {"models": {"loaded": [{"name": "llama3.2:1b"}], "installed": {"models": ["qwen:7b"]}}},
         "posture": {"grade": "F", "checks": [
             {"id": "exposure", "status": "fail", "controls": ["ACC-06", "ACC-01"], "refs": ["LLM10 Unbounded Consumption"],
              "title": "Listens on the LAN"},
             {"id": "auth", "status": "pass", "controls": ["ACC-01"], "refs": []}]}},
        {"id": "x2", "name": "Claude Code", "kind": "coding_agent", "running": False,
         "posture": {"grade": "B", "checks": [{"id": "agency_shell", "status": "warn", "controls": ["AGT-01"],
                                                "refs": ["ASI02"], "disabled": True}]}}],
    "models": [
        {"path": "/root/.cache/huggingface/hub/x/evil.bin", "name": "bad/model", "format": "pytorch", "size": 9,
         "unsafe": ["loading it would run: posix.system"]},
        {"path": "/b/sha", "name": "llama3.2:1b", "format": "gguf", "size": 1, "quant": "Q8_0", "loaded": True}],
    "network_ai": [{"ip": "192.168.1.60", "port": 11434, "product": "Ollama", "auth": "none", "scope": "lan",
                    "name": "gpu-box", "models": ["mistral:7b"]}]}}]
FINDINGS = [{"agent_id": "a1", "id": "f1", "hostname": "srv-01", "category": "model", "key": "unsafe_pickle:/x",
             "title": "Model file would run code when loaded: evil.bin", "severity": "high",
             "evidence": {"controls": ["SUP-03", "SUP-02"]}, "mitre": ["AML.T0010", "AML.T0011"]}]


class Search(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.idx = search.build_index(HOSTS, FINDINGS)

    def q(self, s):
        return search.search(self.idx, s)

    def test_parse(self):
        self.assertEqual(search.parse('ollama host:srv-01 "two words" http://x'),
                         (["ollama", "two words", "http://x"], {"host": ["srv-01"]}))

    def test_empty(self):
        self.assertEqual(self.q("")["total"], 0)

    def test_free_text_groups(self):
        g = self.q("ollama")["groups"]
        self.assertEqual({h["title"] for h in g["agent"]}, {"Ollama"})
        self.assertEqual(len(g["service"]), 1)

    def test_model_filters(self):
        self.assertEqual([h["title"] for h in self.q("unsafe:true type:model")["groups"]["model"]], ["bad/model"])
        self.assertEqual([h["title"] for h in self.q("format:gguf")["groups"]["model"]], ["llama3.2:1b"])
        self.assertIn("agent", self.q("model:qwen")["groups"])                # installed model on an agent
        self.assertIn("service", self.q("model:mistral")["groups"])

    def test_control_filter_only_failing(self):
        g = self.q("control:ACC-06")["groups"]
        self.assertEqual([h["title"] for h in g["agent"]], ["Ollama"])
        self.assertEqual([h["id"] for h in g["control"]], ["ACC-06"])
        self.assertNotIn("agent", self.q("control:AGT-01")["groups"])         # its only AGT-01 check is disabled

    def test_ref_crosswalk(self):
        # Aegida's check says LLM10 (2025); asking for the 2026 number finds it too
        self.assertIn("agent", self.q("ref:LLM10")["groups"])
        self.assertIn("agent", self.q("ref:LLM06:2026")["groups"])

    def test_atlas_and_severity(self):
        g = self.q("atlas:AML.T0010 severity:high")["groups"]
        self.assertEqual([h["id"] for h in g["finding"]], ["f1"])

    def test_grade_scope_host(self):
        self.assertEqual([h["title"] for h in self.q("grade:f")["groups"]["agent"]], ["Ollama"])
        self.assertEqual(len(self.q("scope:lan auth:none")["groups"]["service"]), 1)
        self.assertEqual(self.q("host:nowhere")["total"], 0)

    def test_results_have_no_index_internals(self):
        h = self.q("ollama")["groups"]["agent"][0]
        self.assertNotIn("f", h)
        self.assertNotIn("text", h)
        self.assertTrue(h["why"])

    def test_query_cap(self):
        self.assertLessEqual(len(" ".join(search.parse("a " * 500)[0])), search.MAX_Q)


if __name__ == "__main__":
    unittest.main()
