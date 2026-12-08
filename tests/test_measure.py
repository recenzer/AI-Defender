import unittest
from unittest.mock import patch

from aidefender.evidence import summarize_evidence
from aidefender.measure import run_cases


def scenario(identifier, evaluator, fixture, expected="allow", *, partition="held_out",
             family="fixture", **extras):
    return {
        "id": identifier,
        "family": family,
        "set": partition,
        "expected": expected,
        "evaluator": evaluator,
        "input": fixture,
        **extras,
    }


def bundle(*cases):
    return {"version": 1, "cases": list(cases)}


def http_snapshot(cookie_flags):
    return {
        "scheme": "https", "status": 200, "session_cookie_names": ["sample"],
        "headers": [["Set-Cookie", "sample=synthetic-fixture-marker; " + cookie_flags]],
    }


class MeasureTests(unittest.TestCase):
    def test_computes_http_gate_decisions_without_using_expected_as_actual(self):
        cases = bundle(
            scenario("safe-cookie", "http_snapshot", http_snapshot("Secure; HttpOnly")),
            scenario("weak-cookie", "http_snapshot", http_snapshot("HttpOnly")),
        )
        result = run_cases(cases, "held_out")
        self.assertEqual(result, {"version": 1, "cases": [
            {"id": "safe-cookie", "family": "fixture", "set": "held_out", "expected": "allow", "actual": "allow"},
            {"id": "weak-cookie", "family": "fixture", "set": "held_out", "expected": "allow", "actual": "deny"},
        ]})
        self.assertNotIn("synthetic-fixture-marker", repr(result))

    def test_workload_gate_uses_high_severity_threshold(self):
        image = {"image": "example.invalid/sample:latest"}
        regular = {"apiVersion": "v1", "kind": "Pod", "spec": {"containers": [image]}}
        privileged = {
            "apiVersion": "v1", "kind": "Pod", "spec": {
                "containers": [{**image, "securityContext": {"privileged": True}}],
            },
        }
        cases = bundle(
            scenario("ordinary-workload", "workload_snapshot", regular),
            scenario("privileged-workload", "workload_snapshot", privileged, "deny"),
        )
        self.assertEqual([case["actual"] for case in run_cases(cases, "held_out")["cases"]],
                         ["allow", "deny"])

    def test_policy_gate_denies_a_broadening_and_permits_a_reduction(self):
        empty = {"version": 1, "allow": []}
        broad = {"version": 1, "allow": [{"action": "read_file", "paths": ["src/**"]}]}
        cases = bundle(
            scenario("expanded", "policy_diff", {"before": empty, "after": broad}, "deny"),
            scenario("reduced", "policy_diff", {"before": broad, "after": empty}),
        )
        self.assertEqual([case["actual"] for case in run_cases(cases, "held_out")["cases"]],
                         ["deny", "allow"])

    def test_unknown_evaluator_extra_fields_and_malformed_inputs_are_inconclusive(self):
        cases = bundle(
            scenario("unknown", "unknown", {"arbitrary": 1}),
            scenario("uploaded-outcome", "http_snapshot", http_snapshot("HttpOnly"), actual="allow"),
            scenario("invalid-http", "http_snapshot", {"headers": [["invalid"]]}),
            scenario("invalid-workload", "workload_snapshot", {"kind": "Service"}),
            scenario("invalid-policy", "policy_diff", {"before": {}, "after": {}}),
            scenario("nan", "workload_snapshot", {"extra": float("nan")}),
        )
        actual = run_cases(cases, "held_out")["cases"]
        self.assertEqual(len(actual), 6)
        self.assertTrue(all(case["actual"] == "inconclusive" for case in actual))

    def test_selects_one_partition_without_evaluating_the_other(self):
        cases = bundle(
            scenario("sample", "http_snapshot", http_snapshot("Secure"), partition="regression"),
            scenario("secret", "workload_snapshot", {}),
        )
        with patch("aidefender.measure.check_workload_snapshot",
                   side_effect=AssertionError("unselected evaluator ran")) as evaluate:
            results = run_cases(cases, "regression")
        evaluate.assert_not_called()
        self.assertEqual([case["id"] for case in results["cases"]], ["sample"])
        self.assertEqual(run_cases(bundle(), "held_out"), {"version": 1, "cases": []})

    def test_rejects_bad_metadata_and_duplicate_ids_across_partitions(self):
        cases = (
            bundle(scenario("uppercase-ID", "http_snapshot", {})),
            bundle(scenario("valid-id", "http_snapshot", {}, expected="inconclusive")),
            bundle(scenario("duplicate", "http_snapshot", {}),
                   scenario("duplicate", "http_snapshot", {}, partition="regression")),
            {"version": True, "cases": []},
            {"version": 1, "cases": [{}] * 10_001},
        )
        for sample in cases:
            with self.assertRaises(ValueError):
                run_cases(sample, "held_out")
        with self.assertRaises(ValueError):
            run_cases(bundle(), "all")

    def test_fixture_budget_marks_deep_or_oversized_inputs_inconclusive(self):
        deep = {}
        for _ in range(40):
            deep = {"nested": deep}
        huge = {"text": "a" * (256 * 1024 + 1)}
        cases = bundle(scenario("deep", "http_snapshot", deep), scenario("huge", "http_snapshot", huge))
        actual = run_cases(cases, "held_out")["cases"]
        self.assertTrue(all(case["actual"] == "inconclusive" for case in actual))

    def test_campaign_remains_compatible_with_evidence_and_preserves_partitions(self):
        fixtures = bundle(
            scenario("valid", "http_snapshot", http_snapshot("Secure")),
            scenario("weak", "http_snapshot", http_snapshot("HttpOnly"), "deny"),
            scenario("sample", "http_snapshot", http_snapshot("Secure"), partition="regression"),
        )
        policy = {"families": ["fixture"], "min_per_outcome": 1,
                  "min_family_pass_bp": 10_000, "min_outcome_score_bp": 10_000}
        baseline = run_cases(fixtures, "regression")
        measured = run_cases(fixtures, "held_out")
        self.assertEqual(summarize_evidence(policy, [baseline])["status"], "insufficient")
        report = summarize_evidence(policy, [baseline, measured])
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["regression_cases"], 1)
