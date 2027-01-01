"""The pinned AI Risk Repository catalog and the control IDs Aegida attaches to its checks."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegida_agent import agent_inventory, controls_map  # noqa: E402
from aegida_agent.model import Finding  # noqa: E402
from aegida_console import catalog, rules  # noqa: E402


class Catalog(unittest.TestCase):
    def test_loads_pinned_file(self):
        raw = json.loads(catalog.PATH.read_text())
        self.assertEqual(len(raw["controls"]), 93)
        self.assertTrue(catalog.available())
        self.assertIn("license", raw)
        self.assertNotIn("risks", raw)          # model-generated files stay out

    def test_ref_labels(self):
        self.assertEqual(catalog.ref_label("LLM10")["id"], "LLM10:2025")
        self.assertEqual(catalog.ref_label("LLM10 Unbounded Consumption")["name"], "Unbounded Consumption")
        self.assertTrue(catalog.ref_label("AML.T0051")["url"].startswith("https://atlas.mitre.org/"))
        self.assertEqual(catalog.ref_label("ASI03")["framework"], "OWASP Top 10 for Agentic Applications 2026")
        self.assertEqual(catalog.ref_label("nonsense")["name"], "")

    def test_crosswalk_is_symmetric(self):
        for a, bs in catalog.load()["cross"].items():
            if a.endswith(":2025"):
                for b in bs:
                    if a in catalog.load()["cross"].get(b, []):
                        self.assertIn(a, catalog.crosswalk(b))
        self.assertEqual(catalog.crosswalk("LLM01:2025"), ["LLM01:2026"])

    def test_controls_for_ref(self):
        self.assertIn("SUP-05", catalog.controls_for_ref("ASI04"))
        self.assertIn("INP-01", catalog.controls_for_ref("AML.T0051"))
        self.assertEqual(catalog.controls_for_ref("nothing"), [])

    def test_summary_shape(self):
        s = catalog.summary()
        self.assertEqual(len(s["controls"]), 93)
        self.assertTrue(all({"id", "name", "family", "tools"} <= set(c) for c in s["controls"]))


class ControlsMap(unittest.TestCase):
    def test_every_mapped_id_is_in_catalog(self):
        missing = sorted(i for i in controls_map.all_ids() if not catalog.control(i))
        self.assertEqual(missing, [])

    def test_every_builtin_rule_has_controls(self):
        unmapped = [r["id"] for r in agent_inventory.BUILTIN_RULES if not controls_map.for_check(r["id"])]
        self.assertEqual(unmapped, [])

    def test_finding_prefix_and_exact(self):
        self.assertIn("SUP-03", controls_map.for_finding("model", "unsafe_pickle:/x.pt"))
        self.assertEqual(controls_map.for_finding("vuln", "fix:linux_ollama_bind"), ["ACC-01", "ACC-06"])
        self.assertEqual(controls_map.for_finding("vuln", "fix:linux_ollama_bind_extra"), [])
        self.assertEqual(controls_map.for_finding("nope", "x"), [])

    def test_check_carries_controls(self):
        c = agent_inventory._check("exposure", "t", "fail", "d", ["LLM10"])
        self.assertEqual(c["controls"], controls_map.for_check("exposure"))
        self.assertEqual(c["refs"][0], agent_inventory.REFS["LLM10"])

    def test_finding_dict_gets_controls_without_changing_fingerprint(self):
        f = Finding("model", "unsafe_pickle:/m.pt", "t", "high", "likely", {"path": "/m.pt"})
        before = f.fingerprint
        d = f.to_dict()
        self.assertIn("SUP-03", d["evidence"]["controls"])
        self.assertEqual(d["fingerprint"], before)
        self.assertNotIn("controls", f.evidence)            # the Finding itself is not changed

    def test_atlas_name_current(self):
        self.assertEqual(agent_inventory.REFS["AML.T0010"], "ATLAS AML.T0010 Supply Chain Compromise")


class RulesControls(unittest.TestCase):
    def test_failing_control_field(self):
        a = {"kind": "ai_app", "posture": {"checks": [
            {"id": "x", "status": "fail", "controls": ["AGT-01"]},
            {"id": "y", "status": "pass", "controls": ["ACC-06"]},
            {"id": "z", "status": "warn", "controls": ["ACC-01"], "disabled": True}]}}
        self.assertEqual(rules.FIELDS["failing_control"][1](a), ["AGT-01"])
        r = rules.validate({"title": "t", "status": "warn", "conditions": [
            {"field": "failing_control", "op": "equals", "value": "AGT-01"}], "controls": ["agt-01", "bad", "SUP-02"]})
        self.assertEqual(r["controls"], ["AGT-01", "SUP-02"])
        self.assertEqual(rules.evaluate(a, r)["controls"], ["AGT-01", "SUP-02"])


if __name__ == "__main__":
    unittest.main()
