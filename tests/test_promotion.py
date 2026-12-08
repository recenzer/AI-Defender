import json
from pathlib import Path
import tempfile
import unittest

from aidefender.promotion import evaluate_promotion


def store(root, filename, data):
    path = root / filename
    path.write_text(json.dumps(data), encoding="utf-8")


def plan(*checks):
    return {"version": 1, "scope": "shop.production", "revision": 17, "checks": [
        {"id": "artifact-scan", "kind": "scan", "threshold": "high"}, *checks,
    ]}


class ReleaseGate(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.artifact = Path(area.name, "artifact")
        self.evidence = Path(area.name, "evidence")
        self.artifact.mkdir()
        self.evidence.mkdir()
        (self.artifact / "label.txt").write_text("artifact", encoding="utf-8")

    def assess(self, declaration):
        return evaluate_promotion(declaration, self.artifact, self.evidence, "shop.production", 17)

    def test_artifact_scan_includes_normally_skipped_folders(self):
        self.assertEqual(self.assess(plan())["status"], "passed")
        (self.artifact / "vendor").mkdir()
        (self.artifact / "vendor" / "shipment").write_text("ghp_" + "x" * 36, encoding="utf-8")
        result = self.assess(plan())
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["checks"][0]["issues"], 1)
        self.assertNotIn("ghp_", json.dumps(result))

    def test_operator_snapshot_is_not_taken_from_the_candidate(self):
        passing = {"scheme": "https", "status": 204, "headers": [["Strict-Transport-Security", "max-age=600"]],
                   "require_hsts": True}
        store(self.artifact, "http.json", passing)
        declared = plan({"id": "transport", "kind": "http", "file": "http.json", "threshold": "high"})
        self.assertEqual(self.assess(declared)["status"], "incomplete")
        store(self.evidence, "http.json", {**passing, "headers": []})
        self.assertEqual(self.assess(declared)["status"], "blocked")
        store(self.evidence, "http.json", passing)
        self.assertEqual(self.assess(declared)["status"], "passed")

    def test_broadened_policy_and_missing_snapshot_are_reported_together(self):
        store(self.evidence, "old.json", {"version": 1, "allow": []})
        store(self.artifact, "new.json", {"version": 1, "allow": [{"action": "read_file", "paths": ["**"]}]})
        result = self.assess(plan({"id": "policy", "kind": "policy", "before": "old.json", "after": "new.json"},
                                  {"id": "host", "kind": "windows", "file": "missing.json", "threshold": "high"}))
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual([item["status"] for item in result["checks"]], ["passed", "blocked", "incomplete"])

    def test_scope_and_plan_structure_are_required(self):
        for invalid in ({**plan(), "scope": "shop.test"}, {**plan(), "revision": 18}, {**plan(), "checks": []},
                        plan({"id": "artifact-scan", "kind": "scan", "threshold": "low"}),
                        plan({"id": "host", "kind": "http", "file": "../other.json", "threshold": "high"})):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.assess(invalid)

    def test_binary_only_artifact_is_incomplete(self):
        (self.artifact / "label.txt").unlink()
        (self.artifact / "app.bin").write_bytes(b"blob\0")
        self.assertEqual(self.assess(plan())["status"], "incomplete")

    def test_dependency_gate_requires_inventory_and_blocks_matched_versions(self):
        declared = plan({"id": "dependencies", "kind": "advisories", "file": "osv.json"})
        record = {"id": "TEST-2026-1", "modified": "2026-01-01T00:00:00Z", "affected": [
            {"package": {"ecosystem": "npm", "name": "fixture"}, "versions": ["1.0.0"]},
        ]}
        store(self.evidence, "osv.json", [record])
        self.assertEqual(self.assess(declared)["status"], "incomplete")
        for version, status in (("1.0.0", "blocked"), ("2.0.0", "passed")):
            with self.subTest(version=version):
                store(self.artifact, "package-lock.json", {"lockfileVersion": 3,
                    "packages": {"node_modules/fixture": {"name": "fixture", "version": version}}})
                self.assertEqual(self.assess(declared)["status"], status)
