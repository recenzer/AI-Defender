import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from aidefender.cli import main
from aidefender.imports import from_sarif


def capture(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class CommandLine(unittest.TestCase):
    def test_scanner_reports_locations_without_token(self):
        token = "ghp_" + "x" * 36
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "config example.txt")
            path.write_text(f"token={token}\n", encoding="utf-8")
            code, out, _ = capture(["scan", temp, "--format", "sarif"])
            self.assertEqual(code, 1)
            self.assertNotIn(token, out)
            results = json.loads(out)["runs"][0]["results"]
            self.assertIn("secret.github-token", {item["ruleId"] for item in results})
            self.assertEqual(results[0]["locations"][0]["physicalLocation"]["artifactLocation"][
                "uri"], "config%20example.txt")

    def test_guard_rejects_duplicate_policy_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            policy, request = root / "policy.json", root / "request.json"
            policy.write_text('{"version":1,"version":1,"allow":[]}', encoding="utf-8")
            request.write_text('{"action":"read_file","path":"README.md"}', encoding="utf-8")
            code, out, err = capture(["guard", "--workspace", temp,
                                      "--policy", str(policy), "--request", str(request)])
            self.assertEqual((code, out), (2, ""))
            self.assertIn("validate", err)

    def test_import_never_reprints_message_or_outside_path(self):
        def result(uri):
            return {"ruleId": "sensitive_identifier", "level": "error",
                    "message": {"text": "sensitive external contents"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]}

        accepted, omitted = from_sarif({"version": "2.1.0", "runs": [{"results": [
            result("src/a%20b.py"), result("%2e%2e/sensitive.txt"), result("file:///private.txt"),
        ]}]})
        self.assertEqual(omitted, 2)
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0].path, "src/a b.py")
        self.assertNotIn("sensitive", repr(accepted))

    def test_strict_scan_refuses_to_pass_unsupported_text(self):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "configuration.py").write_text("flag = True\n", encoding="utf-16")
            code, out, _ = capture(["scan", temp, "--format", "json", "--strict"])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["unread_content"], 1)

    def test_external_failed_run_is_not_a_clean_scan(self):
        matches, omissions = from_sarif({"version": "2.1.0", "runs": [{
            "invocations": [{"executionSuccessful": False}],
        }]})
        self.assertEqual((matches, omissions), ([], 1))

    def test_strict_scan_refuses_to_pass_uninspected_agent_configuration(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, ".codex", "config.toml")
            path.parent.mkdir()
            path.write_text("[unclosed", encoding="utf-8")
            code, out, _ = capture(["scan", temp, "--format", "json", "--strict"])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["unsupported_policies"], 1)
