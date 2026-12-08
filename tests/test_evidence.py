import unittest

from aidefender.evidence import summarize_evidence


def policy(*families):
    return {"families": list(families), "min_per_outcome": 1,
            "min_family_pass_bp": 9990, "min_outcome_score_bp": 9990}


def checked(scenario, family, expected, actual=None, cohort="held_out"):
    return {"id": scenario, "family": family, "expected": expected,
            "actual": expected if actual is None else actual, "set": cohort}


def campaign(*cases):
    return {"version": 1, "cases": list(cases)}


class Evidence(unittest.TestCase):
    def test_perfect_unit_regression_cannot_cover_new_family(self):
        summary = summarize_evidence(policy("runtime", "secrets"), [campaign(
            checked("run-1", "runtime", "allow"), checked("run-2", "runtime", "deny"),
            checked("known-1", "secrets", "allow", cohort="regression"),
            checked("known-2", "secrets", "deny", cohort="regression"),
        )])
        self.assertEqual(summary["status"], "insufficient")
        self.assertEqual(summary["passed_families"], 1)
        self.assertEqual(summary["regression_cases"], 2)

    def test_refusing_everything_does_not_pass(self):
        summary = summarize_evidence(policy("runtime"), [campaign(
            checked("good", "runtime", "allow", "deny"), checked("bad", "runtime", "deny"),
        )])
        self.assertEqual(summary["status"], "failed")

    def test_exact_threshold_without_rounding_or_swallowing_uncertainty(self):
        cases = [checked("good", "runtime", "allow")]
        cases += [checked(f"r{i}", "runtime", "deny") for i in range(999)]
        cases.append(checked("unclear", "runtime", "deny", "inconclusive"))
        result = summarize_evidence(policy("runtime"), [campaign(*cases)])
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["families"][0]["results"]["deny"],
                         {"observed": 1000, "correct": 999, "inconclusive": 1})
        self.assertEqual(summarize_evidence(policy("runtime"), [campaign(*cases[0:999], cases[-1])])["status"],
                         "failed")

    def test_duplicate_scenarios_cannot_be_counted_twice(self):
        case = checked("repeat", "runtime", "deny")
        with self.assertRaises(ValueError):
            summarize_evidence(policy("runtime"), [campaign(case), campaign(case)])

    def test_new_family_requires_explicit_triage(self):
        results = summarize_evidence(policy("runtime"), [campaign(
            checked("good", "runtime", "allow"), checked("bad", "runtime", "deny"),
            checked("new", "unclassified", "deny"),
        )])
        self.assertEqual(results["status"], "insufficient")
        self.assertEqual(results["unknown_family_count"], 1)
