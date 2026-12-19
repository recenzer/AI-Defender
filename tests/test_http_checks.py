"""Exercise the offline HTTP response checks using fabricated headers only."""

import unittest

from aidefender.http_checks import check_http_snapshot


class ContextualHTTPChecks(unittest.TestCase):
    def test_requirements_promote_only_when_operator_sets_context(self):
        data = fixture([
            ["Content-Type", "text/html"], ["Strict-Transport-Security", "max-age=0"],
            ["Content-Security-Policy-Report-Only", "frame-ancestors 'none'"],
        ])
        self.assertFalse(any(f.severity == "high" for f in check_http_snapshot(data)))
        selected = check_http_snapshot({**data, "require_hsts": True, "block_embedding": True})
        self.assertEqual({f.rule for f in selected if f.severity == "high"},
                         {"HTTP-HSTS-ZERO", "HTTP-HTML-FRAME-POLICY"})
        data["headers"].append(["X-Frame-Options", "DENY"])
        self.assertNotIn("HTTP-HTML-FRAME-POLICY", {f.rule for f in check_http_snapshot({**data, "block_embedding": True})})

    def test_cookie_replacement_is_explicit_and_does_not_conflate_paths_or_partition(self):
        base = [["Strict-Transport-Security", "max-age=300"],
                ["Set-Cookie", "sid=old; Path=/Shop; Secure; HttpOnly; SameSite=Lax"]]
        for attributes in ("Path=/Shop", "Path=/shop", "Path=/Shop; Partitioned"):
            with self.subTest(attributes=attributes):
                fields = [*base, ["Set-Cookie", f"sid=replacement; {attributes}; Secure; SameSite=Lax"]]
                names = {f.rule for f in check_http_snapshot({**fixture(fields), "session_cookie_names": ["sid"]})}
                self.assertEqual("HTTP-SESSION-HTTPONLY-REMOVED" in names, attributes == "Path=/Shop")

    def test_credentialed_null_origin_is_not_confused_with_wildcard(self):
        for origin, expected in (("null", True), ("*", False), ("https://site.invalid", False)):
            fields = [["Access-Control-Allow-Origin", origin], ["Access-Control-Allow-Credentials", "true"],
                      ["Set-Cookie", "sid=temp; Secure; HttpOnly; SameSite=None"]]
            names = {f.rule for f in check_http_snapshot({**fixture(fields), "session_cookie_names": ["sid"]})}
            self.assertEqual("HTTP-SESSION-CORS-NULL" in names, expected)


def fixture(headers=(), *, scheme="https", status=200, cookies=()):
    return {"scheme": scheme, "status": status, "headers": list(headers), "session_cookie_names": list(cookies)}


def rules(snapshot):
    return [(finding.rule, finding.line) for finding in check_http_snapshot(snapshot)]


class HTTPChecks(unittest.TestCase):
    def test_explicit_security_headers_understood(self):
        self.assertEqual(rules(fixture([
            ["content-type", "text/html; charset=UTF-8"],
            ["STRICT-TRANSPORT-SECURITY", 'includeSubDomains; max-age="3600"'],
            ["Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"],
            ["X-Content-Type-Options", "NoSniff"],
            ["Set-Cookie", "session=synthetic; Secure; HttpOnly; SameSite=Lax"],
            ["Cache-Control", "no-store"],
        ], cookies=["session"])), [])

    def test_hsts_evaluates_first_header_and_flags_duplicate(self):
        self.assertEqual(rules(fixture([
            ["Content-Type", "application/json"],
            ["Strict-Transport-Security", "max-age=0"],
            ["Strict-Transport-Security", "max-age=1200"],
        ])), [("HTTP-HSTS-ZERO", 2), ("HTTP-HSTS-REPEATED", 3)])
        invalid = ["max-age=1; max-age=2", "max-age=no", "max-age=1; includeSubDomains=true", "max-age=1, max-age=2"]
        for value in invalid:
            with self.subTest(value=value):
                self.assertEqual(rules(fixture([["Strict-Transport-Security", value]])), [("HTTP-HSTS-INVALID", 1)])

    def test_omissions_do_not_infer_safety_or_apply_html_baseline_to_api(self):
        self.assertEqual(rules(fixture([["Content-Type", "application/json"]])), [("HTTP-HSTS-MISSING", 1)])
        self.assertFalse(rules(fixture([["Content-Type", "text/html"]], scheme="http", status=204)))
        self.assertFalse(rules(fixture([["Strict-Transport-Security", "max-age=0"]], scheme="http", status=302)))

    def test_report_only_does_not_count_and_nosniff_uses_first_value(self):
        self.assertEqual(rules(fixture([
            ["Strict-Transport-Security", "max-age=1; extra=\"quoted; part\""],
            ["Content-Type", "text/html"],
            ["Content-Security-Policy-Report-Only", "default-src 'none'; frame-ancestors 'none'"],
            ["X-Content-Type-Options", "invalid"],
            ["X-Content-Type-Options", "nosniff"],
        ])), [("HTTP-HTML-CSP-OMISSION", 1), ("HTTP-HTML-FRAME-OMISSION", 1), ("HTTP-HTML-NOSNIFF-OMISSION", 4)])

    def test_explicit_permissive_frame_ancestors_takes_precedence_over_xfo(self):
        self.assertEqual(rules(fixture([
            ["Content-Type", "text/html"],
            ["Content-Security-Policy", "default-src 'self'; frame-ancestors *"],
            ["X-Content-Type-Options", "nosniff"],
            ["X-Frame-Options", "DENY"],
        ], scheme="http")), [("HTTP-HTML-FRAME-OMISSION", 1)])

    def test_session_names_are_explicit_and_values_are_never_reported(self):
        marker = "synthetic-session-value"
        snapshot = fixture([
            ["Set-Cookie", "SESSION=unrelated; SameSite=None"],
            ["Set-Cookie", f"session={marker}; Expires=Wed, 21 Oct 2037 07:28:00 GMT"],
            ["Set-Cookie", "session=removed; Max-Age=0"],
            ["Cache-Control", "max-age=160; unrelated=\"opaque,value\""],
            ["Cache-Control", "public"],
            ["Strict-Transport-Security", "max-age=2"],
        ], cookies=["session"])
        findings = check_http_snapshot(snapshot)
        self.assertEqual([(item.rule, item.line) for item in findings], [
            ("HTTP-SESSION-SECURE-MISSING", 2), ("HTTP-SESSION-HTTPONLY-MISSING", 2),
            ("HTTP-SESSION-SAMESITE-OMISSION", 2), ("HTTP-SESSION-CACHE-PUBLIC", 5),
            ("HTTP-CACHE-AGE-INVALID", 4),
        ])
        self.assertNotIn(marker, repr(findings))
        self.assertTrue(all(item.path == "http-snapshot" for item in findings))
        self.assertEqual(rules({**snapshot, "session_cookie_names": []}), [("HTTP-CACHE-AGE-INVALID", 4)])

    def test_http_session_and_folded_set_cookie(self):
        self.assertEqual(rules(fixture([
            ["Set-Cookie", "session=sample; Secure; HttpOnly; SameSite=Strict"],
            ["Set-Cookie", "placeholder=other, session=sample"],
        ], scheme="http", cookies=["session"])), [("HTTP-SESSION-OVER-HTTP", 1), ("HTTP-COOKIE-FOLDED", 2)])

    def test_private_response_does_not_have_public_cache_finding(self):
        self.assertFalse(rules(fixture([
            ["Set-Cookie", "session=sample; Secure; HttpOnly; SameSite=Strict"],
            ["Cache-Control", "public, private"],
            ["Strict-Transport-Security", "max-age=2"],
        ], cookies=["session"])))

    def test_invalid_snapshots_fail_generically(self):
        marker = "synthetic-do-not-echo"
        malformed = [
            {"scheme": "http", "status": True, "headers": []},
            {"scheme": "http", "status": 200, "headers": {"name": marker}},
            fixture([["X-Custom", f"one\r\n{marker}"]]),
            fixture([[f"bad {marker}", "value"]]),
            fixture([["X-Custom", "x" * 8193]]),
            fixture([["X-Custom", "x"]] * 257),
            fixture(cookies=[marker + " whitespace"]),
        ]
        for snapshot in malformed:
            with self.assertRaises(ValueError) as error:
                check_http_snapshot(snapshot)
            self.assertNotIn(marker, str(error.exception))


if __name__ == "__main__":
    unittest.main()
