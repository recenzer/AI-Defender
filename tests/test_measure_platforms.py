import json
from pathlib import Path
import unittest

from aidefender.measure import run_cases


class PlatformMeasurements(unittest.TestCase):
    def test_snapshot_adapters_use_the_same_gate_as_the_commands(self):
        examples = Path(__file__).resolve().parents[1] / "examples"
        good = {
            "windows_snapshot": json.loads((examples / "windows-snapshot.json").read_text(encoding="utf-8")),
            "php_snapshot": json.loads((examples / "php-snapshot.json").read_text(encoding="utf-8")),
            "ssh_snapshot": (examples / "ssh-snapshot.txt").read_text(encoding="utf-8"),
        }
        bad = {
            "windows_snapshot": {**good["windows_snapshot"], "defender": {**good["windows_snapshot"]["defender"],
                                                                          "RealTimeProtectionEnabled": False}},
            "php_snapshot": {**good["php_snapshot"], "ini": {**good["php_snapshot"]["ini"],
                                                              "display_errors": "On"}},
            "ssh_snapshot": good["ssh_snapshot"].replace("permitrootlogin no", "permitrootlogin yes"),
        }
        cases = []
        for choices, suffix in ((good, "allow"), (bad, "deny")):
            for name, value in choices.items():
                cases.append({"id": f"{name}-{suffix}", "family": "server-configuration", "set": "regression",
                              "evaluator": name, "input": value, "expected": suffix})
        outcomes = run_cases({"version": 1, "cases": cases}, "regression")["cases"]
        self.assertEqual([case["actual"] for case in outcomes], ["allow"] * 3 + ["deny"] * 3)
