"""The offline catalog lists security checks, never gaps or third-party records."""

import json
import unittest

from aidefender.rules import RULES, counts
from release_fixtures import invoke


class RuleCatalogTests(unittest.TestCase):
    def test_command_counts_unique_security_checks(self):
        code, stdout, stderr = invoke("rules", "--format", "json")
        self.assertEqual((code, stderr), (0, ""))
        result = json.loads(stdout)
        self.assertEqual(result["counts"], counts())
        self.assertEqual(result["rules"], json.loads(json.dumps(RULES)))
        all_ids = []
        for category, minimum in {"project": 100, "infrastructure": 100, "integrity": 10}.items():
            rules = [item for group in result["rules"][category].values() for item in group]
            self.assertGreaterEqual(len(rules), minimum)
            self.assertEqual(result["counts"][category], len(rules))
            all_ids += rules
        self.assertEqual(len(set(all_ids)), len(all_ids))
        self.assertFalse(any(token in rule.upper() for rule in all_ids
                             for token in ("INCOMPLETE", "UNRESOLVED", "UNINSPECTED", "COVERAGE-GAP", "OSV", "SARIF")))
        code, stdout, _ = invoke("rules")
        self.assertEqual(code, 0)
        self.assertIn(" / ".join(map(str, counts().values())), stdout)
