import contextlib
from base64 import b64decode
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aidefender.cli import main
from aidefender.imports import from_sarif
from aidefender.secrets import redact_credentials


def capture(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class CommandLine(unittest.TestCase):
    def test_guard_export_pins_bytes_and_publishes_all_or_nothing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp, "workspace")
            root.mkdir()
            policy_path = Path(temp, "policy.json")
            requests_path = Path(temp, "requests.json")
            policy_path.write_text(json.dumps({"version": 1, "allow": [
                {"action": "read_file", "paths": ["public/**"]},
            ]}), encoding="utf-8")
            folder = root / "public"
            folder.mkdir()
            filename = "operator-note.txt"
            path = folder / filename
            data = "approved text\n".encode("utf-8")
            path.write_bytes(data)
            approved = {"route": "instructions", "path": f"public/{filename}", "sha256": sha256(data).hexdigest()}
            args = ["guard-export", "--workspace", str(root), "--policy", str(policy_path),
                    "--requests", str(requests_path)]

            def export(*entries):
                requests_path.write_text(json.dumps({"version": 1, "files": list(entries)}), encoding="utf-8")
                return capture(args)

            code, out, err = export(approved)
            self.assertEqual((code, err), (0, ""))
            self.assertNotIn(filename, out)
            reply, = json.loads(out)["files"]
            self.assertEqual((reply["route"], b64decode(reply["bodyBase64"])), ("instructions", data))
            self.assertEqual(export(approved, {**approved, "route": "another", "sha256": "0" * 64})[:2], (2, ""))
            self.assertEqual(export(approved, approved)[:2], (2, ""))
            self.assertEqual(export({**approved, "path": ".env"})[:2], (2, ""))
            marker = ("ghp_" + "Ac1" * 12).encode("ascii")
            path.write_bytes(marker)
            code, out, err = export({**approved, "sha256": sha256(marker).hexdigest()})
            self.assertEqual((code, out), (2, ""))
            self.assertNotIn(marker.decode("ascii"), err)

    def test_osv_capture_reports_complete_queries_and_withholds_partial_snapshots(self):
        calls = []

        def fake_osv(request):
            calls.append(request)
            return {"results": [{}]}

        with tempfile.TemporaryDirectory() as temp:
            lockfile = Path(temp, "package-lock.json")
            lockfile.write_text(json.dumps({"lockfileVersion": 3, "packages": {
                "node_modules/fixture": {"version": "1.2.3"},
            }}), encoding="utf-8")
            with patch("aidefender.osv_capture.fetch_public_osv", side_effect=fake_osv):
                code, out, err = capture(["osv-capture", temp])
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(calls, [{"queries": [{"version": "1.2.3", "package": {
                "ecosystem": "npm", "name": "fixture",
            }}]}])
            snapshot = json.loads(out)
            self.assertEqual(snapshot["queries"], [
                {"ecosystem": "npm", "name": "fixture", "version": "1.2.3", "advisories": []},
            ])
            with patch("aidefender.osv_capture.fetch_public_osv", return_value={"results": []}):
                self.assertEqual(capture(["osv-capture", temp])[:2], (2, ""))
            marker = "ghp_" + "Ac1" * 12
            lockfile.write_text(json.dumps({"lockfileVersion": 3, "packages": {
                f"node_modules/{marker}": {"version": "1.2.3"},
            }}), encoding="utf-8")
            with patch("aidefender.osv_capture.fetch_public_osv") as fetch:
                code, out, err = capture(["osv-capture", temp])
                self.assertEqual((code, out), (2, ""))
                self.assertNotIn(marker, err)
            fetch.assert_not_called()
            lockfile.unlink()
            with patch("aidefender.osv_capture.fetch_public_osv") as fetch:
                self.assertEqual(capture(["osv-capture", temp])[:2], (2, ""))
            fetch.assert_not_called()

    def test_advisories_distinguishes_empty_or_incomplete_inputs_from_a_clear_match(self):
        vulnerable = {"ecosystem": "npm", "name": "fixture", "version": "1.0.0"}
        records = [{"id": "TEST-2026-1", "modified": "2026-01-01T00:00:00Z", "affected": [
            {"package": {"ecosystem": "npm", "name": "fixture"}, "versions": ["1.0.0"]},
        ]}]
        newer = {**vulnerable, "version": "2.0.0"}
        cases = (
            ({"packages": [newer]}, records, 0, []),
            ({"packages": [], "lockfiles": []}, [], 2,
             ["no_supported_lockfiles", "no_packages", "no_active_advisories"]),
            ({"packages": [newer], "unsupported_files": ["uv.lock"], "omitted_packages": 1}, records,
             2, ["unsupported_lockfiles", "omitted_packages"]),
            ({"packages": [newer]}, [{**records[0], "withdrawn": "2026-02-01T00:00:00Z"}],
             2, ["no_active_advisories"]),
            ({"packages": [vulnerable], "omitted_packages": 1}, records, 1, ["omitted_packages"]),
        )
        with tempfile.TemporaryDirectory() as temp:
            inventory_path = Path(temp, "inventory.json")
            records_path = Path(temp, "records.json")
            args = ["advisories", "--inventory", str(inventory_path), "--records", str(records_path)]
            for inventory, supplied_records, expected_code, expected_gaps in cases:
                with self.subTest(inventory=inventory, expected_code=expected_code):
                    inventory_path.write_text(json.dumps(inventory), encoding="utf-8")
                    records_path.write_text(json.dumps(supplied_records), encoding="utf-8")
                    code, out, err = capture(args)
                    self.assertEqual((code, err), (expected_code, ""))
                    self.assertEqual(json.loads(out)["input_gaps"], expected_gaps)

    def test_scanner_checks_path_names_even_when_file_content_is_binary(self):
        directory_marker = "npm_" + "Ac2" * 12
        file_marker = "sk_" + "live_" + "Bd3" * 8
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / "normal" / directory_marker
            directory.mkdir(parents=True)
            for name in ("one.txt", "two.txt"):
                (directory / name).write_text("ordinary project data", encoding="utf-8")
            (root / (file_marker + ".bin")).write_bytes(b"nontext\x00fixture")
            code, out, err = capture(["scan", temp, "--format", "json", "--strict"])
            self.assertEqual((code, err), (1, ""))
            report = json.loads(out)
            self.assertEqual((report["scanned"], report["skipped"]), (2, 1))
            self.assertCountEqual([(item["rule"], item["path"]) for item in report["findings"]], [
                ("secret.credential-in-path", "normal/[redacted-secret]"),
                ("secret.credential-in-path", "[redacted-secret].bin"),
            ])
            self.assertNotIn(directory_marker, out)
            self.assertNotIn(file_marker, out)

    def test_path_findings_respect_the_scan_limit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for prefix in ("Ac2", "Bd3"):
                (root / ("npm_" + prefix * 12)).mkdir()
            with patch("aidefender.scan.MAX_FINDINGS", 1):
                code, out, _ = capture(["scan", temp, "--format", "json", "--strict"])
            result = json.loads(out)
            self.assertEqual((code, result["errors"], len(result["findings"])), (2, 1, 1))

    def test_scanner_masks_credentials_in_paths_without_losing_findings(self):
        markers = ("npm_" + "Ac2" * 12, "npm_" + "Bd3" * 12)
        with tempfile.TemporaryDirectory() as temp:
            project = Path(temp, "project")
            for folder in (*markers, "ordinary"):
                directory = project / folder
                directory.mkdir(parents=True)
                (directory / "compose.yaml").write_text("services:\n  fixture:\n    privileged: true\n", encoding="utf-8")

            imported = Path(temp, "external.sarif")
            imported.write_text(json.dumps({
                "version": "2.1.0", "runs": [{"results": [{
                    "ruleId": "external", "level": "warning", "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "%6e" + markers[0][1:] + "/manual.txt"},
                        "region": {"startLine": 1},
                    }}],
                }]}],
            }), encoding="utf-8")

            for output_format in ("text", "json", "sarif"):
                with self.subTest(output_format=output_format):
                    code, out, err = capture(["scan", str(project), "--format", output_format,
                                              "--import-sarif", str(imported), "--strict"])
                    self.assertEqual((code, err), (1, ""))
                    for marker in markers:
                        self.assertNotIn(marker, out)
                    prefix = "%5Bredacted-secret%5D/" if output_format == "sarif" else "[redacted-secret]/"
                    self.assertEqual(out.count(prefix + "compose.yaml"), 2)
                    self.assertIn(prefix + "manual.txt", out)
                    self.assertIn("ordinary/compose.yaml", out)

    def test_credential_redaction_merges_overlapping_matches(self):
        nested_marker = "glpat-" + "Ab2-" * 6 + "ghp_" + "C3" * 18 + ".012345678"
        self.assertEqual(redact_credentials("internal/" + nested_marker + "/file.txt"),
                         "internal/[redacted-secret]/file.txt")

    def test_scanner_reports_additional_credentials_without_recording_their_values(self):
        legacy_gitlab_marker = "glpat-" + "Ac1_" * 5
        routable_gitlab_marker = "glpat-" + "Bd2-" * 9 + ".012345678"
        versioned_gitlab_marker = "glpat-" + "Ce3_" * 9 + ".01.012345678"
        npm_marker = "npm_" + "Ac2" * 12
        stripe_marker = "sk_" + "live_" + "Bd3" * 8
        restricted_marker = "rk_" + "live_" + "Ce4" * 33
        expected = {
            legacy_gitlab_marker: "secret.gitlab-token",
            routable_gitlab_marker: "secret.gitlab-token",
            versioned_gitlab_marker: "secret.gitlab-token",
            npm_marker: "secret.npm-token",
            stripe_marker: "secret.stripe-live-key",
            restricted_marker: "secret.stripe-live-key",
        }
        controls = [
            legacy_gitlab_marker + "X",
            "long-" + legacy_gitlab_marker,
            "glpat-" + "X" * 29 + ".placeholder",
            npm_marker + "X", npm_marker[:-1],
            "pk_" + "live_" + "Bd3" * 8,
            "sk_" + "test_" + "Bd3" * 8,
            stripe_marker[:-1], restricted_marker + "X",
        ]
        with tempfile.TemporaryDirectory() as temp:
            fixture = Path(temp, "configuration.env")
            fixture.write_text("\n".join(f"sample_{line}={value}&next=1"
                                         for line, value in enumerate([*expected, *controls], 1)), encoding="utf-8")
            code, out, err = capture(["scan", temp, "--format", "json", "--strict"])
            self.assertEqual((code, err), (1, ""))
            self.assertCountEqual([(entry["line"], entry["rule"]) for entry in json.loads(out)["findings"]],
                                  list(enumerate(expected.values(), 1)))
            for value in expected:
                self.assertNotIn(value, out)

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
