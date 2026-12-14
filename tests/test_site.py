"""Verify the website workflow with synthetic captures and actual local analyzer binaries."""

import json
from pathlib import Path
from time import time
import unittest
from unittest.mock import patch

from aidefender import server_check
from aidefender.reports import _report_site
from aidefender.site_tools import _nuclei_inputs, _transport
from aidefender.tool_files import SITE_FILES, tools_dir
from test_extended_snapshot import html, FIXED_POLICY


class WebsiteCapture(unittest.TestCase):
    def test_bad_address_and_missing_runtime_do_not_connect(self):
        with patch.object(server_check, "_run") as run:
            for url in ("http://example.test", "https://127.0.0.1", "https://a@example.test"):
                with self.assertRaises(ValueError):
                    server_check.check_site(url)
            with patch.object(server_check.sys, "platform", "win32"), \
                    patch.object(server_check, "verified_tool", side_effect=server_check.ToolError("missing")):
                self.assertEqual(server_check.check_site("example.test").issue, "site_runtime_missing")
            with patch.object(server_check.sys, "platform", "linux"), patch.object(server_check, "_tool", return_value=None):
                self.assertEqual(server_check.check_site("example.test").issue, "web_runner")
            run.assert_not_called()

    def test_matchers_receive_only_selected_values(self):
        fields = _nuclei_inputs([
            ["Host", "private.test"], ["Set-Cookie", "session=private"], ["Server", "private"],
            ["Permissions-Policy", 'camera=(), microphone=("https://private.test"), geolocation=()'],
            ["Content-Security-Policy-Report-Only", "report-uri https://private.test"],
        ])
        self.assertEqual(fields, [["permissions-policy", "camera=(), geolocation=()"],
                                  ["content-security-policy-report-only", "present"]])

    def test_linux_uses_system_node_with_the_basic_capture(self):
        response = json.dumps(html(FIXED_POLICY)).encode()
        with patch.object(server_check.sys, "platform", "linux"), \
                patch.object(server_check, "_tool", return_value="/usr/bin/node"), \
                patch.object(server_check, "_run", return_value=(0, response, b"")) as run:
            check = server_check.check_site("example.test")
        self.assertFalse(check.incomplete)
        self.assertEqual(run.call_args.args[0][0], "/usr/bin/node")
        self.assertEqual(run.call_args.args[0][2], "read-http")

    def test_certificate_expiration_is_reported_with_a_fixed_clock(self):
        now = 1_800_000_000
        result, info = _transport({"protocol": "TLSv1.3", "expires": now + 86400}, now)
        self.assertEqual(result[0].rule, "SITE-TLS-RENEWAL")
        self.assertEqual(info.details[-1], "1")
        self.assertEqual(_transport({"protocol": "TLSv1.3", "expires": now}, now)[1].status, "incomplete")

    @unittest.skipUnless((tools_dir() / "site" / SITE_FILES["node"].filename).is_file(),
                         "the prepared Windows site bundle is required")
    def test_one_capture_feeds_real_engines_and_same_origin_framing_is_accepted(self):
        for flagged in (True, False):
            page = html(FIXED_POLICY.replace("frame-ancestors 'none'", "frame-ancestors 'self'"))
            page["headers"].extend([
                ["Referrer-Policy", "unsafe-url" if flagged else "strict-origin-when-cross-origin"],
                ["Permissions-Policy", "camera=(), geolocation=()"],
            ])

            def capture(args, timeout):
                self.assertEqual(args[2], "read-site")
                policy = json.loads(Path(args[-1]).read_bytes())
                self.assertFalse(policy["block_embedding"])
                response = {"capture": page, "transport": {"protocol": "TLSv1.3", "expires": int(time()) + 5000000}}
                return 0, json.dumps(response).encode(), b""

            with patch.object(server_check, "_run", side_effect=capture) as run:
                result = server_check.check_site("example.test")
            run.assert_called_once()
            self.assertFalse(result.incomplete, result)
            reports = {tool.name: tool for tool in result.tools}
            self.assertEqual({reports[key].status for key in ("nuclei", "mdn", "csp", "connection")}, {"completed"})
            self.assertIn("geolocation-off", reports["nuclei"].details)
            self.assertEqual([x.rule for x in result.findings], ["MDN-REFERRER-POLICY-SHARING"] if flagged else [])
            self.assertIn("HTTPS-ответов 1", _report_site(result)[1])
