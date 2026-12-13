"""Additional configuration diagnostics on synthetic captures, without contacting any target."""

from dataclasses import replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from aidefender import server_check as collector
from aidefender.extended_snapshot import SESSION_HINTS, extended_http, extra_docker, extra_ssh
from aidefender.nuclei_report import HEADERS
from aidefender.reports import _report_server
from aidefender.tool_files import TOOLS, tools_dir
from aidefender.tool_rules import rule_ids
from release_fixtures import invoke


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
NODE = collector._tool("node")
CSP_READY = bool(NODE and (tools_dir() / TOOLS["csp"].filename).is_file())
FIXED_POLICY = "default-src 'self'; object-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'"


def html(policy=FIXED_POLICY):
    headers = [["Content-Type", "text/html; charset=utf-8"], ["Strict-Transport-Security", "max-age=31536000"],
               ["X-Content-Type-Options", "nosniff"]]
    if policy is not None:
        headers.append(["Content-Security-Policy", policy])
    return {"scheme": "https", "status": 200, "headers": headers, "require_hsts": True,
            "block_embedding": True, "session_cookie_names": []}


def ssh_text(bad):
    return ((EXAMPLES / "ssh-snapshot.txt").read_text(encoding="utf-8").rstrip() +
            "\nkbdinteractiveauthentication no\n" +
            ("logingracetime 0\nmaxauthtries 7\n" if bad else "logingracetime 60\nmaxauthtries 6\n"))


def docker_item(bad):
    data = json.loads((EXAMPLES / "container-snapshot.json").read_bytes())
    data["HostConfig"].update({"Memory": 0 if bad else 134217728, "OomKillDisable": bad,
                               "LogConfig": {"Type": "none" if bad else "local"}})
    data["State"] = {"Health": {"Status": "unhealthy" if bad else "healthy"}}
    data["Name"] = "/app-1"
    return data


def cli_snapshot(kind, data, *options):
    with TemporaryDirectory() as tmp:
        path = Path(tmp, "snapshot")
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        code, result, err = invoke(kind, path, *options)
        if err:
            raise AssertionError(err)
        return code, json.loads(result)


class ExtraSnapshots(unittest.TestCase):
    def test_both_ssh_checks_can_clear_and_missing_values_are_a_gap(self):
        for bad in (True, False):
            extra, runs = extra_ssh(ssh_text(bad))
            self.assertEqual({f.rule for f in extra}, set(rule_ids("EXT-SSH-")) if bad else set())
            self.assertEqual((runs[0].status, runs[0].inputs), ("completed", 2))
            code, data = cli_snapshot("ssh-snapshot", ssh_text(bad), "--extended")
            self.assertEqual((code, data["incomplete"], data["finding_count"]), (0, False, 2 if bad else 0))
            self.assertEqual(cli_snapshot("ssh-snapshot", ssh_text(bad))[1]["findings"], [])
        for extra in ("", "MaxAuthTries 0\n", "logingracetime invalid\n", "MaxAuthTries 6\nMaxAuthTries 7\n"):
            code, data = cli_snapshot("ssh-snapshot", (EXAMPLES / "ssh-snapshot.txt").read_text() + extra, "--extended")
            self.assertEqual((code, data["incomplete"], data["tools"][0]["reason"]), (2, True, "ssh_fields"))

    def test_docker_readings_only_when_applicable(self):
        for bad in (True, False):
            item = docker_item(bad)
            extra, runs = extra_docker([docker_item(False), item])
            self.assertEqual({f.rule for f in extra}, set(rule_ids("EXT-DOCKER-")) if bad else set())
            self.assertTrue(all(f.line == 2 for f in extra))
            self.assertEqual((runs[0].status, runs[0].inputs), ("completed", 2))
            code, data = cli_snapshot("container-snapshot", item, "--extended")
            self.assertEqual((code, data["incomplete"], data["finding_count"]), (0, False, 3 if bad else 0))
            self.assertEqual(cli_snapshot("container-snapshot", item)[1]["findings"], [])
        safe = docker_item(False)
        safe["State"] = {"Health": None}
        safe["HostConfig"]["OomKillDisable"] = None
        self.assertEqual(cli_snapshot("container-snapshot", safe, "--extended")[0], 0)
        safe["HostConfig"]["OomKillDisable"] = True
        self.assertFalse(extra_docker(safe)[0])  # Positive memory limit.
        del safe["HostConfig"]["LogConfig"]
        self.assertEqual(cli_snapshot("container-snapshot", safe, "--extended")[0], 2)
        self.assertEqual(extra_docker([])[1][0].status, "skipped")

    def test_new_cookie_context_is_bounded_and_headers_are_not_five_findings(self):
        for name in SESSION_HINTS:
            page = html(None)
            page["headers"].append(["Set-Cookie", f"{name}=sensitive; SameSite=Lax"])
            extra, runs = extended_http(page, None)
            self.assertIn("HTTP-SESSION-SECURE-MISSING", [f.rule for f in extra])
            self.assertIn("HTTP-SESSION-HTTPONLY-MISSING", [f.rule for f in extra])
            self.assertEqual((runs[0].details, runs[1].inputs, runs[2].status), (tuple(HEADERS), 1, "skipped"))
            self.assertNotIn("sensitive", repr((extra, runs)))
            self.assertEqual(runs[1].findings, 2)
            page["headers"][-1][1] += "; HttpOnly; Secure"
            page["headers"].extend([[key, "present"] for key in HEADERS])
            corrected, completed = extended_http(page, None)
            self.assertFalse(any(f.rule.startswith("HTTP-SESSION-") for f in corrected))
            self.assertEqual(completed[0].details, ())
            page["session_cookie_names"] = ["custom"]
            self.assertEqual(extended_http(page, None)[1][1].status, "skipped")
        page = html(None)
        page["headers"].append(["Set-Cookie", "theme=example"])
        self.assertFalse(any(f.rule.startswith("HTTP-SESSION-") for f in extended_http(page, None)[0]))

    def test_non_html_report_only_multiple_missing_and_broken_tools(self):
        page = html(None)
        page["headers"].append(["Content-Security-Policy-Report-Only", FIXED_POLICY])
        self.assertEqual(extended_http(page, None)[1][-1].reason, "no_csp")
        page["headers"][0][1] = "application/json"
        self.assertEqual(extended_http(page, None)[1][-1].reason, "not_html")
        for policies in ([FIXED_POLICY, "script-src 'unsafe-inline'"], [FIXED_POLICY + ", script-src 'unsafe-inline'"]):
            page = html(None)
            page["headers"].extend([["Content-Security-Policy", value] for value in policies])
            extra, runs = extended_http(page, None)
            self.assertEqual(runs[-1].reason, "multiple_policies")
            self.assertFalse(any(f.rule == "HTTP-HTML-CSP-UNSAFE-INLINE" for f in extra))
            self.assertEqual(cli_snapshot("http-snapshot", page, "--extended")[0], 2)
        with TemporaryDirectory() as empty, patch.dict(os.environ, {"AIDEFENDER_TOOLS_DIR": empty}):
            code, report = cli_snapshot("http-snapshot", html(), "--extended")
            self.assertEqual((code, report["incomplete"], report["tools"][-1]["reason"]), (2, True, "missing"))
            self.assertEqual(report["findings"], [])
            check = collector.Check(tools=extended_http(html(), None)[1])
            title, summary, text = _report_server(collector.ServerReport(check, None, None))
            self.assertEqual(title, "Проверка неполная")
            self.assertIn("Завершено 0 из 1", summary)
            self.assertIn("Google CSP Evaluator", text)
            self.assertNotIn("Замечаний по текущим правилам нет", text)

    def test_site_accepts_same_origin_framing_and_still_flags_missing_restrictions(self):
        target = collector.selected_target("https://example.test", "", web=True, ssh=False, docker=False)

        def simulate(args, _timeout):
            page = html(policy)
            settings = json.loads(Path(args[-1]).read_bytes())
            self.assertIs(settings["block_embedding"], False)
            page["block_embedding"] = settings["block_embedding"]
            return 0, json.dumps(page).encode(), b""

        for policy, expected in (
            ("default-src 'self'; frame-ancestors 'self'", []),
            ("default-src 'self'", ["HTTP-HTML-FRAME-OMISSION"]),
            (FIXED_POLICY, []),
        ):
            with patch.object(collector, "_run", side_effect=simulate), patch.object(collector, "_tool", return_value="node"):
                result = collector.check_server(target)
            self.assertFalse(result.web.incomplete)
            self.assertEqual([item.rule for item in result.web.findings], expected)

    def test_projection_is_read_only_minimal_and_matches_original_scope(self):
        for key in ("Memory", "OomKillDisable", "LogConfig.Type", "State.Health.Status"):
            self.assertIn(key, collector._EXT_DOCKER_COMMAND)
            self.assertNotIn(key, collector._DOCKER_COMMAND)
        for key in (".Env", ".Config.Cmd", ".State.Health.Log", ".LogConfig.Config", ".Healthcheck", ".Output"):
            self.assertNotIn(key, collector._EXT_DOCKER_COMMAND)
        with patch.object(collector, "_remote", return_value=(0, b"0\n", None)):
            empty = collector._inspect_docker("dummy", extended=True)
            self.assertEqual((empty.containers, empty.tools[0].status, empty.incomplete), (0, "skipped", False))


@unittest.skipUnless(CSP_READY, "prepare the pinned Google CSP Evaluator and Node.js for local integration")
class RealCspEvaluator(unittest.TestCase):
    def test_all_selected_diagnostics_and_clean_policy(self):
        cases = [
            ("default-src 'self'; frame-ancestors 'none'; script-src 'nonce-abc'", ["MISSING-BASE-URI", "NONCE-LENGTH"]),
            ("frame-ancestors 'none'", ["MISSING-OBJECT-SRC", "MISSING-SCRIPT-SRC"]),
            ("default-src 'self'; script-src 'self' http://example.invalid; objcet-src 'none'",
             ["SRC-HTTP", "UNKNOWN-DIRECTIVE"]),
            ("default-src 'self' img-src 'self'; script-src self", ["INVALID-KEYWORD", "MISSING-SEMICOLON"]),
            (FIXED_POLICY, []),
        ]
        seen = set()
        for value, expected in cases:
            findings, tools = extended_http(html(value), NODE)
            actual = {f.rule for f in findings if f.rule.startswith("CSP-EVALUATOR-")}
            self.assertEqual((tools[-1].status, tools[-1].findings), ("completed", len(expected)))
            self.assertEqual(actual, {"CSP-EVALUATOR-" + diagnostic for diagnostic in expected})
            self.assertNotIn("example.invalid", repr((findings, tools)))
            seen.update(actual)
        self.assertEqual(seen, set(rule_ids("CSP-EVALUATOR-")))
        self.assertEqual(extended_http(html(), None)[1][-1].reason, "node")
        code, report = cli_snapshot("http-snapshot", html(), "--extended")
        self.assertEqual((code, report["incomplete"], report["finding_count"]), (0, False, 0))

    def test_only_one_inline_finding_and_no_false_confirmation_from_styles(self):
        page = html(FIXED_POLICY + "; style-src 'self' 'unsafe-inline'")
        self.assertEqual(extended_http(page, NODE)[0], [])
        page["headers"][-1][1] = FIXED_POLICY.replace("script-src 'self'", "script-src 'self' 'unsafe-inline'")
        self.assertEqual([f.rule for f in extended_http(page, NODE)[0]], ["HTTP-HTML-CSP-UNSAFE-INLINE"])

    def test_all_three_sections_share_existing_captures_in_both_modes(self):
        def simulate(args, _timeout):
            if args[0] == NODE:
                policy = json.loads(Path(args[-1]).read_bytes())
                page = html("default-src 'self' img-src 'self'; frame-ancestors 'none'")
                page["session_cookie_names"] = policy["session_cookie_names"]
                seen.append((args[2], policy["session_cookie_names"]))
                return 0, json.dumps(page).encode(), b""
            if args[-1] == collector._SSHD_COMMAND:
                seen.append("ssh")
                return 0, ssh_text(True).encode(), b""
            self.assertIn(args[-1], (collector._DOCKER_COMMAND, collector._EXT_DOCKER_COMMAND))
            seen.append("extended" if args[-1] == collector._EXT_DOCKER_COMMAND else "docker")
            return 0, b"1\n" + json.dumps(docker_item(True)).encode() + b"\n", b""

        target = collector.selected_target("https://example.test", "deploy@host.test", web=True, ssh=True, docker=True)
        for extended in (False, True):
            seen = []
            with patch.object(collector, "_run", side_effect=simulate) as called, \
                 patch.object(collector, "_tool", side_effect=lambda key: NODE if key == "node" else "dummy"):
                result = collector.check_server(replace(target, extended=extended))
            self.assertEqual(called.call_count, 3)
            self.assertCountEqual(seen, ["ssh", "extended" if extended else "docker",
                                         ("read-http-extended", list(SESSION_HINTS)) if extended else ("read-http", [])])
            title, summary, text = _report_server(result, target)
            self.assertIn("Завершено 3 из 3", summary)
            self.assertIn("Замечаний 6" if extended else "Замечаний 0", summary)
            if extended:
                self.assertEqual(title, "Есть замечания")
                for key in ("CSP-EVALUATOR-MISSING-SEMICOLON", "Контейнер app-1", "LoginGraceTime", "Permissions-Policy"):
                    self.assertIn(key, text)
            else:
                self.assertNotIn("Расширенные проверки", text)
