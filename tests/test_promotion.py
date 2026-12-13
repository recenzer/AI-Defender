from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aidefender.advisories import OSV_QUERY_MAX_AGE, OSV_QUERY_SOURCE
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

    def test_artifact_scan_blocks_a_credential_shaped_path_in_a_shipped_folder(self):
        folder = self.artifact / "vendor"
        folder.mkdir()
        marker = "npm_" + "Bz8" * 12
        asset = folder / (marker + ".bin")
        asset.write_bytes(b"binary\0fixture")
        result = self.assess(plan())
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["checks"][0]["issues"], 1)
        self.assertNotIn(marker, json.dumps(result))
        asset.rename(folder / "asset.bin")
        self.assertEqual(self.assess(plan())["status"], "passed")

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

    def test_dependency_gate_requires_fresh_pinned_coverage_for_every_locked_package(self):
        now = 1_800_000_000
        first = {"ecosystem": "npm", "name": "first-fixture", "version": "1.0.0", "advisories": []}
        second = {"ecosystem": "npm", "name": "second-fixture", "version": "2.0.0", "advisories": []}
        snapshot = {"version": 1, "source": OSV_QUERY_SOURCE, "started_at": now, "queries": [first, second]}
        advisory = {"id": "TEST-2026-1", "modified": "2026-01-01T00:00:00Z"}
        fields = {"id": "dependencies", "kind": "advisories", "file": "osv.json"}

        def verify(evidence, *, sha=None):
            raw = json.dumps(evidence).encode("utf-8")
            (self.evidence / "osv.json").write_bytes(raw)
            check = {**fields, "sha256": sha if sha is not None else sha256(raw).hexdigest()}
            with patch("aidefender.promotion.time", return_value=now):
                result = self.assess(plan(check))
            return result["checks"][1]["status"], result["checks"][1]["reason"]

        with self.assertRaises(ValueError):
            self.assess(plan(fields))
        self.assertEqual(verify(snapshot), ("incomplete", "dependency_inputs_incomplete"))
        store(self.artifact, "package-lock.json", {"lockfileVersion": 3, "packages": {
            f"node_modules/{item['name']}": {"version": item["version"]} for item in (first, second)
        }})
        self.assertEqual(verify(snapshot), ("passed", "passed"))
        self.assertEqual(verify(snapshot, sha="0" * 64), ("incomplete", "dependency_evidence_digest_mismatch"))
        self.assertEqual(verify({**snapshot, "queries": [{**first, "advisories": [advisory]}, second]}),
                         ("blocked", "dependency_advisory_matched"))

        variants = {
            "legacy advisory list": [advisory],
            "missing package": {**snapshot, "queries": [first]},
            "wrong version": {**snapshot, "queries": [first, {**second, "version": "2.0.1"}]},
            "duplicate package": {**snapshot, "queries": [first, first]},
            "unfinished response": {**snapshot, "queries": [first, {**second, "next_page_token": "fixture"}]},
            "missing response": {**snapshot, "queries": [first, {k: v for k, v in second.items() if k != "advisories"}]},
            "expired report": {**snapshot, "started_at": now - OSV_QUERY_MAX_AGE - 1},
            "future report": {**snapshot, "started_at": now + 1},
        }
        for label, evidence in variants.items():
            with self.subTest(label=label):
                self.assertEqual(verify(evidence), ("incomplete", "dependency_coverage_incomplete"))

        (self.artifact / "package-lock.json").rename(self.artifact / "npm-shrinkwrap.json")
        self.assertEqual(verify(snapshot), ("incomplete", "dependency_inputs_incomplete"))
