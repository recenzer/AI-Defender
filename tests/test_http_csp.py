"""Offline enforcing CSP fixtures, including combined and repeated policies."""

import json
from pathlib import Path
import tempfile
import unittest

from aidefender.http_checks import check_http_snapshot
from aidefender.http_csp import CSP_GUIDANCE
from release_fixtures import invoke


CASES = (
    ("HTTP-HTML-CSP-BASE-WILDCARD", "base-uri https:",
     "base-uri 'self'"),
    ("HTTP-HTML-CSP-FORM-WILDCARD", "form-action https:",
     "form-action 'self'"),
    ("HTTP-HTML-CSP-OBJECT-WILDCARD", "object-src https:",
     "object-src 'self'"),
    ("HTTP-HTML-CSP-CONNECT-WILDCARD", "connect-src https:",
     "connect-src 'self'"),
    ("HTTP-HTML-CSP-FRAME-WILDCARD", "frame-src https:",
     "frame-src 'self'"),
    ("HTTP-HTML-CSP-WORKER-WILDCARD", "worker-src https:",
     "worker-src 'self'"),
    ("HTTP-HTML-CSP-STYLE-WILDCARD", "style-src https:",
     "style-src 'self'"),
    ("HTTP-HTML-CSP-IMG-WILDCARD", "img-src https:",
     "img-src 'self'"),
    ("HTTP-HTML-CSP-FONT-WILDCARD", "font-src https:",
     "font-src 'self'"),
    ("HTTP-HTML-CSP-MEDIA-WILDCARD", "media-src https:",
     "media-src 'self'"),
    ("HTTP-HTML-CSP-MANIFEST-WILDCARD", "manifest-src https:",
     "manifest-src 'self'"),
    ("HTTP-HTML-CSP-SCRIPT-DATA", "script-src data:",
     "script-src 'self'"),
    ("HTTP-HTML-CSP-SCRIPT-BLOB", "script-src-elem blob:",
     "script-src-elem 'self'"),
    ("HTTP-HTML-CSP-STYLE-DATA", "style-src-elem data:",
     "style-src-elem 'self'"),
    ("HTTP-HTML-CSP-WASM-EVAL", "script-src 'wasm-unsafe-eval'",
     "script-src 'self'"),
    ("HTTP-HTML-CSP-MIXED-NONE", "object-src 'none' 'self'",
     "object-src 'none'"),
    ("HTTP-HTML-CSP-HASH-SIZE", "script-src 'sha256-YWJj'",
     "script-src 'sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='"),
    ("HTTP-HTML-CSP-TT-WILDCARD", "trusted-types *",
     "trusted-types app"),
    ("HTTP-HTML-CSP-TT-DUPLICATES", "trusted-types app 'allow-duplicates'",
     "trusted-types app"),
    ("HTTP-HTML-CSP-TT-TARGET", "require-trusted-types-for script",
     "require-trusted-types-for 'script'"),
    ("HTTP-HTML-CSP-SANDBOX-ORIGIN", "sandbox allow-scripts allow-same-origin",
     "sandbox allow-scripts"),
    ("HTTP-HTML-CSP-SANDBOX-NAVIGATION", "sandbox allow-top-navigation",
     "sandbox allow-top-navigation-by-user-activation"),
    ("HTTP-HTML-CSP-SANDBOX-POPUPS", "sandbox allow-popups allow-popups-to-escape-sandbox",
     "sandbox allow-popups"),
    ("HTTP-HTML-CSP-REPORT-HTTP", "report-uri http://private.invalid",
     "report-uri https://private.invalid"),
    ("HTTP-HTML-CSP-REPORT-SAMPLE", "script-src 'report-sample'; report-to group",
     "script-src 'self'; report-to group"),
)


def snapshot(*policies):
    return {"scheme": "http", "status": 200, "headers": [
        ["Content-Type", "text/html"], ["X-Content-Type-Options", "nosniff"],
        ["Content-Security-Policy", "frame-ancestors 'none'"],
        *[["Content-Security-Policy", policy] for policy in policies],
    ]}


class CSPTests(unittest.TestCase):
    def test_cli_pairs(self):
        self.assertEqual(len(CSP_GUIDANCE), 25)
        self.assertEqual(set(CSP_GUIDANCE), {rule for rule, _, _ in CASES})
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "snapshot.json")
            for rule, positive, negative in CASES:
                for value, expected in ((positive, [(rule, 4)]), (negative, [])):
                    with self.subTest(rule=rule, value=value):
                        path.write_text(json.dumps(snapshot(value)), encoding="utf-8")
                        status, output, error = invoke("http-snapshot", path)
                        self.assertEqual((status, error), (0, ""))
                        self.assertNotIn("private.invalid", output)
                        report = json.loads(output)
                        self.assertFalse(report["incomplete"])
                        self.assertEqual([(f["rule"], f["line"]) for f in report["findings"]], expected)

    def test_policy_intersection_and_precedence(self):
        for policies in (
            ("frame-src https:", "child-src 'none'"),
            ("connect-src * , default-src 'self'",),
            ("script-src blob: data: 'strict-dynamic'",),
            ("script-src data:; script-src-elem 'self'",),
            ("script-src blob:", "sandbox"),
            ("style-src *; style-src-elem 'self'",),
            ("worker-src *", "script-src 'self'"),
            ("trusted-types *", "trusted-types app"),
            ("sandbox allow-top-navigation", "sandbox"),
            ("img-src 'self'; IMG-SRC *",),
        ):
            with self.subTest(policies=policies):
                self.assertEqual(check_http_snapshot(snapshot(*policies)), [])

    def test_only_enforced_html_and_first_location(self):
        policy = "FoRm-AcTiOn\t*"
        data = snapshot(policy, policy)
        self.assertEqual([(f.rule, f.line) for f in check_http_snapshot(data)],
                         [("HTTP-HTML-CSP-FORM-WILDCARD", 4)])
        self.assertFalse(check_http_snapshot({**data, "status": 204}))
        data = snapshot(policy)
        data["headers"][-1][0] += "-Report-Only"
        self.assertFalse(check_http_snapshot(data))
