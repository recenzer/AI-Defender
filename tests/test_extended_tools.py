"""Optional local engines, failure boundaries and stable user-facing reports."""

from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event, Timer
from time import monotonic
import unittest
from unittest.mock import patch

from aidefender import tool_runner
from aidefender.model import Finding
from aidefender.reports import _report
from aidefender.scan import scan_project
from aidefender.scan_control import scan_cancellation, ScanCancelled
from aidefender.tool_files import TOOLS, ToolError, tools_dir, verified_tool
from aidefender.tool_rules import rule_ids, russian_help
from aidefender.tool_runner import ProjectTools
from release_fixtures import invoke


def _have_project_engines():
    try:
        for key in ("ruff", "hadolint"):
            verified_tool(key)
    except ToolError:
        return False
    return True


PROJECT_ENGINES = _have_project_engines()


class Boundaries(unittest.TestCase):
    def test_inventory_and_supplemental_rules_are_separate(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {"AIDEFENDER_TOOLS_DIR": str(Path(tmp).resolve())}):
            code, out, err = invoke("tools", "--format", "json")
            self.assertEqual((code, err), (2, ""))
            report = json.loads(out)
            self.assertEqual(len(report["tools"]), 3)
            self.assertTrue(all(tool["status"] in {"missing", "platform"} for tool in report["tools"]))
            self.assertEqual([len(tool["rules"]) for tool in report["tools"]], [8, 8, 8])
            self.assertEqual(len(report["additional_snapshot_rules"]), 5)
            native = invoke("rules", "--format", "json")[1]
            for rule in rule_ids(""):
                self.assertNotIn(rule, native)
                self.assertTrue(all(russian_help(rule)))

    def test_default_does_not_run_tools_and_incomplete_extension_is_visible(self):
        with TemporaryDirectory() as folder, TemporaryDirectory() as empty, \
             patch.dict(os.environ, {"AIDEFENDER_TOOLS_DIR": empty}), patch.object(tool_runner, "run_json") as run:
            Path(folder, "file.py").write_text("x = 1\n", encoding="utf-8")
            code, out, _ = invoke("scan", folder, "--strict", "--format", "json")
            self.assertEqual(code, 0)
            self.assertNotIn("tools", json.loads(out))
            code, out, _ = invoke("scan", folder, "--extended", "--format", "json")
            report = json.loads(out)
            self.assertEqual((code, report["incomplete"], report["findings"]), (2, True, []))
            self.assertEqual([item["status"] for item in report["tools"]], ["incomplete", "skipped"])
            code, out, _ = invoke("scan", folder, "--extended", "--format", "sarif")
            info = json.loads(out)["runs"][0]["invocations"][0]
            self.assertFalse(info["executionSuccessful"])
            self.assertIn("ruff", info["toolExecutionNotifications"][0]["message"]["text"])
            run.assert_not_called()

    def test_missing_and_modified_files_are_rejected_before_use(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {"AIDEFENDER_TOOLS_DIR": str(Path(folder).resolve())}):
            csp = TOOLS["csp"]
            with self.assertRaisesRegex(ToolError, "missing"):
                verified_tool("csp")
            Path(folder, csp.filename).write_bytes(b"x" * csp.size)
            with self.assertRaisesRegex(ToolError, "untrusted"):
                verified_tool("csp")
            with patch.dict(os.environ, {"AIDEFENDER_TOOLS_DIR": "./tools"}):
                with self.assertRaisesRegex(ToolError, "untrusted"):
                    verified_tool("csp")

    def test_bad_output_oversized_output_and_timeout_fail_closed(self):
        if not sys.executable or getattr(sys, "frozen", False):
            self.skipTest("an installed Python interpreter is required")
        with TemporaryDirectory() as folder, patch.object(tool_runner, "MAX_OUTPUT", 64):
            for text, reason in [('{"private":"not-an-array"}', "bad_output"),
                                 ('[{"private": 1, "private": 2}]', "bad_output"),
                                 ("x" * 1000, "output_limit")]:
                with self.assertRaisesRegex(ToolError, "^" + reason + "$"):
                    tool_runner.run_json([sys.executable, "-I", "-B", "-c", f"print({text!r})"], folder)
            with self.assertRaisesRegex(ToolError, "^timeout$"):
                tool_runner.run_json([sys.executable, "-I", "-B", "-c", "import time; time.sleep(2)"],
                                     folder, timeout=0.1)

    def test_cancel_stops_a_running_local_analyzer(self):
        cancel = Event()
        timer = Timer(0.25, cancel.set)
        timer.start()
        self.addCleanup(timer.cancel)
        started = monotonic()
        with TemporaryDirectory() as folder, scan_cancellation(cancel):
            with self.assertRaises(ScanCancelled):
                tool_runner.run_json([sys.executable, "-I", "-B", "-c", "import time; time.sleep(8)"],
                                     folder, timeout=9)
        self.assertLess(monotonic() - started, 5)

    @unittest.skipUnless(sys.platform in {"win32", "linux"}, "native memory sampler")
    def test_memory_limit_stops_a_running_child(self):
        with TemporaryDirectory() as folder, self.assertRaisesRegex(ToolError, "^memory_limit$"):
            tool_runner.run_json([sys.executable, "-I", "-B", "-c", "import time; time.sleep(8)"],
                                 folder, timeout=3, max_rss=1024**2)

    def test_reject_bogus_records_or_unexpected_output_locations(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for item in (None, {}, {"code": "S113", "filename": str(directory.parent / "file.py"), "location": {"row": 1}},
                         {"code": "S113", "filename": str(directory / "file.py"), "location": {"row": True}},
                         {"code": "unexpected", "filename": str(directory / "file.py"), "location": {"row": 1}}):
                with self.assertRaisesRegex(ToolError, "bad_output"):
                    tool_runner._parse("ruff", [item], {"file.py": "source.py"}, directory)

    def test_limits_and_deduplication(self):
        batch = ProjectTools()
        with patch.object(tool_runner, "MAX_BYTES", 1):
            batch.add("file.py", b"xx")
        ruff, docker = list(batch.analyze([], None))
        self.assertEqual((ruff[0].reason, docker[0].status), ("input_limit", "skipped"))
        batch = ProjectTools()
        batch.add("file.py", b"content")
        primary = Finding("secret.example", "high", "file.py", 1, "value", "fix")
        second = Finding("RUFF-S105", "medium", "file.py", 1, "value", "fix")
        with patch.object(tool_runner, "_analyze", return_value=([second], 0)):
            ruff, _ = list(batch.analyze([primary], None))
        self.assertEqual((ruff[0].findings, ruff[1]), (0, []))

    def test_nonapplicable_inputs_are_explicit_without_requiring_tools(self):
        with TemporaryDirectory() as folder:
            Path(folder, "file.txt").write_text("text\n", encoding="utf-8")
            report = scan_project(Path(folder), extended=True)
            self.assertFalse(report.incomplete)
            self.assertEqual([tool.reason for tool in report.tools], ["no_files", "no_files"])


@unittest.skipUnless(PROJECT_ENGINES, "prepare reviewed native tools to run local integration tests")
class InstalledEngines(unittest.TestCase):
    def test_real_tools_all_selected_ids_match_and_clear_after_edits(self):
        py = b'''import os, requests, jinja2
from cryptography.hazmat.primitives.asymmetric import rsa
password = "example_alpha"
connect(password="example_beta")
def fn(password="example_gamma"): pass
os.chmod("public",0o777)
target="/tmp/demo"
requests.get("https://example.invalid")
key=rsa.generate_private_key(public_exponent=65537,key_size=1024)
template=jinja2.Environment(autoescape=False)
'''
        fixed = b'''import os, tempfile, requests, jinja2
from cryptography.hazmat.primitives.asymmetric import rsa
password = os.environ["DEMO"]
connect(password=password)
def fn(password): pass
os.chmod("private",0o600)
target=tempfile.gettempdir()
requests.get("https://example.invalid",timeout=10)
key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
template=jinja2.Environment(autoescape=True)
'''
        bad_docker = b'''FROM sample:latest AS build
RUN echo sample | cat
COPY a b /app
EXPOSE 70000
CMD ["first"]
CMD ["second"]
ENTRYPOINT ["a"]
ENTRYPOINT ["b"]
'''
        fixed_docker = b'''FROM sample:v1 AS build
RUN echo sample
COPY a b /app/
EXPOSE 8080
CMD ["second"]
ENTRYPOINT ["b"]
'''
        stages = b"FROM sample:v1 AS base\nFROM sample:v1 AS base\nCOPY --from=base /src /copy\n"
        with TemporaryDirectory() as folder:
            directory = Path(folder)
            for state in ("before", "after"):
                before = state == "before"
                (directory / "пример.py").write_bytes(py if before else fixed)
                (directory / "Dockerfile").write_bytes(bad_docker if before else fixed_docker)
                (directory / "stage.Dockerfile").write_bytes(
                    stages if before else stages.replace(b"AS base\nCOPY", b"AS app\nCOPY"))
                progress = []
                scan = scan_project(directory, extended=True, tool_progress=lambda *args: progress.append(args))
                self.assertEqual(progress, [("ruff", 1), ("hadolint", 2)])
                self.assertEqual([tool.status for tool in scan.tools], ["completed", "completed"])
                for prefix in ("RUFF-", "HADOLINT-"):
                    expected = set(rule_ids(prefix)) if before else set()
                    self.assertEqual({f.rule for f in scan.findings if f.rule.startswith(prefix)}, expected)
                report = json.dumps(asdict(scan))
                for marker in ("example_alpha", "example_beta", "example_gamma", "unit0.", "example.invalid"):
                    self.assertNotIn(marker, report)
                if before:
                    self.assertIn("пример.py:8", _report(scan)[2])
                    self.assertIn("ограничения по времени", _report(scan)[2])

    def test_one_click_demonstration_and_strict_exit(self):
        with TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "app.py").write_text('import requests\nrequests.get("https://example.invalid")\n', encoding="utf-8")
            (path / "Dockerfile").write_text('FROM sample:latest\nCMD ["a"]\nCMD ["b"]\n', encoding="utf-8")
            self.assertEqual(scan_project(path).findings, [])
            code, text, _ = invoke("scan", path, "--extended", "--strict", "--fail-on", "medium")
            self.assertEqual(code, 1)
            for key in ("HADOLINT-DL4003", "HADOLINT-DL3007", "RUFF-S113", "findings 3"):
                self.assertIn(key, text)
            (path / "app.py").write_text('import requests\nrequests.get("https://example.invalid",timeout=5)\n')
            (path / "Dockerfile").write_text('FROM sample:v1\nCMD ["b"]\n')
            code, text, _ = invoke("scan", path, "--extended", "--strict", "--fail-on", "medium")
            self.assertEqual(code, 0)
            self.assertIn("findings 0", text)

    def test_ignore_untrusted_local_tool_settings_and_never_execute_target(self):
        with TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "ruff.toml").write_text("invalid option!\n")
            (path / ".hadolint.yaml").write_text("ignored: [DL3007]\n")
            (path / "input.pyw").write_text('raise RuntimeError("no run")\nimport requests\n'
                                            'requests.get("https://example.invalid")  # noqa: S113\n')
            (path / "Dockerfile.dev").write_text("# hadolint ignore=DL3007\nFROM sample:latest\n")
            before = {p.name: p.read_bytes() for p in path.iterdir()}
            run = scan_project(path, extended=True)
            self.assertEqual({p.name: p.read_bytes() for p in path.iterdir()}, before)
            self.assertEqual({f.rule for f in run.findings if f.rule.startswith(("RUFF-", "HADOLINT-"))},
                             {"RUFF-S113", "HADOLINT-DL3007"})
            self.assertTrue(all(t.status == "completed" for t in run.tools))

    def test_bad_syntax_is_a_gap_without_replaying_parser_messages(self):
        with TemporaryDirectory() as folder:
            Path(folder, "bad.py").write_text("def DO_NOT_EXPORT(\n")
            Path(folder, "Dockerfile").write_text("FROM\n")
            code, out, _ = invoke("scan", folder, "--extended", "--format", "json")
            report = json.loads(out)
            self.assertEqual((code, report["incomplete"]), (2, True))
            self.assertEqual([item["reason"] for item in report["tools"]], ["syntax", "syntax"])
            self.assertNotIn("DO_NOT_EXPORT", out)
