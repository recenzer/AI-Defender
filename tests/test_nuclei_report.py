"""Sanitized local fixtures. Nothing in an imported report is a destination or a command."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from aidefender.nuclei_report import HEADERS, MAX_LINE, exit_code, summarize
from release_fixtures import invoke


def captured():
    # Keep the distribution of a pasted 31-match report, including two TLS observations.
    marker = 'https://private-fixture.invalid/hidden?value=DO-NOT-EXPORT'
    rows = [
        ("dns-waf-detect:provider", "dns", ""), ("waf-detect:server", "http", ""),
        ("tls-version", "ssl", '["tls12"]'), ("tls-version", "ssl", '["tls13"]'),
        ("robots-txt-endpoint:endpoints", "http", '["/example"]'), ("robots-txt", "http", ""),
        ("security-txt", "http", '["private@example.invalid"]'),
        *[("rdap-whois:" + name, "http", '["DO-NOT-EXPORT"]') for name in (
            "registrationDate", "lastChangeDate", "expirationDate", "registrarIANAId", "registrarName",
            "registrarUrl", "registrarEmail", "registrarPhone", "status", "nameServers", "secureDNS")],
        *[("http-missing-security-headers:" + key, "http", "") for key in HEADERS],
        ("sitemap-detect", "http", ""), ("tech-detect:server", "http", ""),
        ("addeventlistener-detect", "http", ""),
        ("weak-csp-detect:unsafe-script-src", "http",
         """["default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'; """
         """script-src 'self' 'unsafe-inline' https://static.invalid; style-src 'self' 'unsafe-inline'; """
         """connect-src 'self' https://exam\\\n\nExample, [12/13/2026 3:35 PM]\\\nple.invalid"]"""),
        ("txt-fingerprint", "dns", '["DO-NOT-EXPORT"]'), ("nameserver-fingerprint", "dns", ""),
        ("ssl-issuer", "ssl", ""), ("ssl-dns-names", "ssl", ""),
    ]
    text = ["Example, [12/13/2026 3:35 PM]", "[WRN] Deprecated format", "[INF] Templates loaded: 11734"]
    text.append("[INF] Using Interactsh Server: do-not-export.invalid")
    text += [f"[{template}] [{protocol}] [info] {marker} {value}" for template, protocol, value in rows]
    text.extend(("[INF] Scan completed in 3m. 31 matches found.", "[INF] HTTP connections: 14536 total"))
    return "\n".join(text)


class NucleiReportTests(unittest.TestCase):
    def test_pasted_text_is_grouped_without_leaking_input(self):
        report = summarize(captured())
        self.assertEqual((exit_code(report), report["matches"], report["by_severity"]["info"]), (0, 31, 31))
        self.assertEqual((report["review_count"], report["header_count"], report["fact_count"]), (1, 5, 25))
        self.assertEqual(report["review"][0]["kind"], "script_inline")
        self.assertEqual(report["tls_versions_observed"], ["1.2", "1.3"])
        self.assertEqual(report["warnings"], 1)
        self.assertTrue(report["interactsh_mentioned"])
        self.assertNotIn("do-not-export.invalid", json.dumps(report))
        for tag in ("private-fixture", "DO-NOT-EXPORT", "private@example", "static.invalid"):
            self.assertNotIn(tag, json.dumps(report))

    def test_only_effective_script_directive_is_evidence(self):
        for policy in ("script-src 'self'; style-src 'unsafe-inline'",
                       "default-src 'unsafe-inline'; script-src 'self'", "script-src 'nonce-YWJj' 'unsafe-inline'"):
            data = f'[weak-csp-detect:unsafe-script-src] [http] [info] example.invalid ["{policy}"]'
            self.assertEqual(summarize(data)["review"][0]["kind"], "csp_review")

    def test_invalid_missing_or_truncated_evidence(self):
        source = captured()
        for data in ("", "random text", "[INF] Starting", source.split("[INF] Scan completed")[0],
                     source.replace("31 matches", "32 matches"), source + "\n[ERR] failed",
                     source + "\n[unknown] [http] [unrecognized] ignored",
                     '{"info":', '{"template-id":"id","info":{"severity":"info","severity":"high"}}',
                     "a" * (MAX_LINE + 1)):
            with self.subTest(length=len(data)):
                self.assertEqual(exit_code(summarize(data)), 2)
        self.assertEqual(exit_code(summarize("[INF] Scan completed in 1s. 0 matches found.")), 0)

    def test_jsonl_uses_only_allowlisted_data_and_keeps_severity(self):
        records = [
            {"template-id": "fake-secret", "info": {"severity": "high", "name": "DO-NOT-EXPORT"},
             "matched-at": "https://private.invalid/", "request": "secret", "response": "secret"},
            {"template-id": "http-missing-security-headers", "matcher-name": "permissions-policy",
             "info": {"severity": "info"}},
            {"template-id": "tls-version", "info": {"severity": "info"}, "extracted-results": ["tls13"]},
        ]
        data = "\n".join(json.dumps(item) for item in records)
        report = summarize(data)
        self.assertEqual((exit_code(report), report["matches"], report["review_count"]), (1, 3, 1))
        self.assertEqual(report["review"][0]["lines"], [1])
        self.assertEqual(report["tls_versions_observed"], ["1.3"])
        self.assertFalse(report["has_completion_summary"])
        self.assertFalse(any(item in json.dumps(report) for item in ("private", "secret", "DO-NOT-EXPORT")))
        incomplete = summarize(data + "\n{")
        self.assertEqual((exit_code(incomplete), incomplete["review_count"]), (2, 1))

    def test_bad_jsonl_mixed_formats_and_counter_limit_are_never_silent(self):
        from unittest.mock import patch

        record = '{"template-id":"id","info":{"severity":"info"}}'
        self.assertEqual(exit_code(summarize(record + "\nbroken")), 2)
        self.assertEqual(exit_code(summarize("[INF] Nuclei\n" + record)), 2)
        self.assertEqual(exit_code(summarize("broken\n" + record, jsonl=True)), 2)
        with patch("aidefender.nuclei_report.MAX_MATCHES", 31):
            self.assertEqual(exit_code(summarize(captured())), 0)
            self.assertEqual(exit_code(summarize(captured() + "\n[more] [http] [info] location")), 2)

    def test_split_csp_respects_later_script_restrictions_and_incomplete_text(self):
        prefix = '[weak-csp-detect:unsafe-script-src] [http] [info] example.invalid '
        for payload in ("""["default-src 'unsafe-inline'; scr\nTest, [12/13/2026 3:35 PM]\nipt-src 'self'"]""",
                        """["script-src 'unsafe-inline'", "script-src 'self'"]""",
                        """["script-src 'unsafe-inline'"""):
            data = prefix + payload + "\n[tls-version] [ssl] [info] endpoint"
            review = summarize(data)
            self.assertEqual((review["matches"], review["review"][0]["kind"]), (2, "csp_review"))
        allowed = {"template-id": "weak-csp-detect", "info": {"severity": "info"},
                   "extracted-results": ["script-src 'unsafe-inline'"]}
        self.assertEqual(summarize(json.dumps(allowed))["review"][0]["kind"], "script_inline")

    def test_windows_powershell_text_and_escaped_markdown_keep_policy_context(self):
        escaped = captured().replace("://", r"\://").replace(".invalid", r"\.invalid")
        with TemporaryDirectory() as tmp:
            file = Path(tmp, "Отчёт.log")
            file.write_text(escaped, encoding="utf-16")
            code, out, err = invoke("nuclei-report", file)
            self.assertEqual((code, err), (0, ""))
            report = json.loads(out)
            self.assertEqual((report["matches"], report["review"][0]["kind"]), (31, "script_inline"))
            self.assertNotIn("DO-NOT-EXPORT", out)

    def test_cli_only_opens_a_saved_report(self):
        with TemporaryDirectory() as tmp:
            file = Path(tmp, "Отчёт.txt")
            file.write_text("\ufeff" + captured().replace("[info]", "\x1b[34m[info]\x1b[0m"), encoding="utf-8")
            code, out, err = invoke("nuclei-report", file)
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(json.loads(out)["review_count"], 1)
            self.assertNotIn("DO-NOT-EXPORT", out)
            self.assertEqual(invoke("nuclei-report", file.with_suffix(".missing"))[0], 2)
            file.write_bytes(b"\xff")
            self.assertEqual(invoke("nuclei-report", file)[0], 2)
