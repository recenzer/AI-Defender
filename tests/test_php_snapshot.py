import unittest

from aidefender.php_snapshot import check_php_snapshot


_CLEAN_INI = {
    "display_errors": "0",
    "display_startup_errors": "Off",
    "log_errors": "1",
    "allow_url_include": "0",
    "session.use_strict_mode": "1",
    "session.use_only_cookies": "On",
    "session.use_trans_sid": "0",
    "session.use_cookies": "1",
    "session.cookie_secure": "On",
    "session.cookie_httponly": "1",
}


def snapshot(ini=None, **context):
    return {
        "version": 1,
        "production": True,
        "sapi": "fpm-fcgi",
        "https_only": True,
        "native_sessions": True,
        "ini": dict(_CLEAN_INI) if ini is None else ini,
        **context,
    }


def rules(data):
    return [item.rule for item in check_php_snapshot(data)]


class PhpSnapshotTests(unittest.TestCase):
    def test_explicit_safe_values_across_supported_web_sapis(self):
        for sapi in ("fpm-fcgi", "cgi-fcgi", "apache2handler", "litespeed"):
            with self.subTest(sapi=sapi):
                self.assertEqual(check_php_snapshot(snapshot(sapi=sapi)), [])

    def test_production_settings_and_native_cookie_flags_are_detected(self):
        ini = {
            "display_errors": "stdout",
            "display_startup_errors": "1",
            "log_errors": "",
            "allow_url_include": "On",
            "allow_url_fopen": "1",
            "session.use_strict_mode": "0",
            "session.use_only_cookies": "Off",
            "session.use_trans_sid": "On",
            "session.use_cookies": "1",
            "session.cookie_secure": "0",
            "session.cookie_httponly": "Off",
        }
        data = snapshot(ini)
        findings = check_php_snapshot(data)
        self.assertEqual({item.rule for item in findings}, {
            "PHP-DISPLAY-ERRORS",
            "PHP-DISPLAY-STARTUP-ERRORS",
            "PHP-ERROR-LOGGING-OFF",
            "PHP-URL-INCLUDE-ENABLED",
            "PHP-SESSION-STRICT-MODE-OFF",
            "PHP-SESSION-NONCOOKIE-IDS",
            "PHP-SESSION-TRANSPARENT-ID",
            "PHP-SESSION-COOKIE-SECURE-OFF",
            "PHP-SESSION-COOKIE-HTTPONLY-OFF",
        })
        self.assertEqual(check_php_snapshot({**data, "production": False}), [])
        self.assertTrue(all(item.path == "php-snapshot" and item.line == 1 for item in findings))

    def test_cookie_findings_require_https_native_sessions_and_cookie_transport(self):
        ini = {**_CLEAN_INI, "session.cookie_secure": "0", "session.cookie_httponly": "0"}
        self.assertEqual(rules(snapshot(ini, https_only=False)), [])
        self.assertEqual(rules(snapshot(ini, https_only=None)), ["PHP-SNAPSHOT-COVERAGE-GAP"])
        self.assertEqual(rules(snapshot(ini, native_sessions=False)), [])
        self.assertEqual(rules(snapshot(ini, native_sessions=None)), ["PHP-SNAPSHOT-COVERAGE-GAP"])
        self.assertEqual(rules(snapshot({**ini, "session.use_cookies": "0"})),
                         ["PHP-SESSION-COOKIES-OFF"])

    def test_url_include_finding_requires_both_options(self):
        ini = {**_CLEAN_INI, "allow_url_include": "1", "allow_url_fopen": "0"}
        self.assertEqual(rules(snapshot(ini)), [])
        del ini["allow_url_fopen"]
        self.assertEqual(rules(snapshot(ini)), ["PHP-SNAPSHOT-COVERAGE-GAP"])
        ini["allow_url_fopen"] = "1"
        self.assertEqual(rules(snapshot(ini)), ["PHP-URL-INCLUDE-ENABLED"])

    def test_unavailable_settings_errors_and_stderr_do_not_look_safe(self):
        base = {**_CLEAN_INI, "log_errors": None, "session.cookie_secure": None}
        self.assertEqual(rules(snapshot(base)), ["PHP-SNAPSHOT-COVERAGE-GAP"])
        self.assertEqual(rules(snapshot({**_CLEAN_INI, "display_errors": "stderr"})),
                         ["PHP-SNAPSHOT-COVERAGE-GAP"])
        self.assertEqual(rules(snapshot({**base, "display_errors": "1"})),
                         ["PHP-DISPLAY-ERRORS", "PHP-SNAPSHOT-COVERAGE-GAP"])

    def test_malformed_snapshot_fails_without_exposing_values(self):
        marker = "sensitive-fixture-text"
        invalid = (
            snapshot(sapi="cli"),
            snapshot(sapi=marker),
            snapshot(https_only="yes"),
            snapshot(native_sessions=1),
            snapshot(production=1),
            snapshot(version=True),
            snapshot({**_CLEAN_INI, "display_errors": False}),
            snapshot({**_CLEAN_INI, "display_errors": "0\n" + marker}),
            snapshot({**_CLEAN_INI, "display_errors": "0" * 257}),
            snapshot({f"unrelated.{index}": "0" for index in range(33)}),
            {**snapshot(), "unknown": marker},
        )
        for sample in invalid:
            with self.assertRaises(ValueError) as raised:
                check_php_snapshot(sample)
            self.assertNotIn(marker, str(raised.exception))

    def test_unknown_short_values_are_not_returned_in_findings(self):
        marker = "sensitive-fixture-text"
        findings = check_php_snapshot(snapshot({**_CLEAN_INI, "display_errors": marker}))
        self.assertEqual([item.rule for item in findings], ["PHP-SNAPSHOT-COVERAGE-GAP"])
        self.assertNotIn(marker, repr(findings))
