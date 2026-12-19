"""CLI regression cases for literal Django web settings."""

import unittest

from aidefender.web_config import WEB_GUIDANCE
from release_fixtures import scan_text


_PREFIX = 'INSTALLED_APPS = ["django.contrib.auth"]\n'
_CASES = (
    ("HTTPS_REDIRECT_OFF", "SECURE_SSL_REDIRECT", "False", "True"),
    ("HSTS_OFF", "SECURE_HSTS_SECONDS", "0", "86400"),
    ("NOSNIFF_OFF", "SECURE_CONTENT_TYPE_NOSNIFF", "False", "True"),
    ("REFERRER_FULL_URL", "SECURE_REFERRER_POLICY", "'unsafe-url'", "'same-origin'"),
    ("OPENER_ISOLATION_OFF", "SECURE_CROSS_ORIGIN_OPENER_POLICY", "'unsafe-none'", "'same-origin'"),
    ("SESSION_CROSS_SITE", "SESSION_COOKIE_SAMESITE", "'None'", "'Lax'"),
    ("CSRF_CROSS_SITE", "CSRF_COOKIE_SAMESITE", "'None'", "'Strict'"),
    ("CSRF_WILDCARD_ORIGINS", "CSRF_TRUSTED_ORIGINS", "['https://*.example.org']", "['https://example.org']"),
    ("HTTPS_EXEMPT_ALL", "SECURE_REDIRECT_EXEMPT", "['^.*$']", "['^health/$']"),
    ("REQUEST_SIZE_UNLIMITED", "DATA_UPLOAD_MAX_MEMORY_SIZE", "None", "1048576"),
    ("REQUEST_FIELDS_UNLIMITED", "DATA_UPLOAD_MAX_NUMBER_FIELDS", "None", "100"),
    ("UPLOAD_COUNT_UNLIMITED", "DATA_UPLOAD_MAX_NUMBER_FILES", "None", "10"),
    ("UPLOAD_DIRECTORY_WORLD_WRITABLE", "FILE_UPLOAD_DIRECTORY_PERMISSIONS", "0o777", "0o750"),
    ("EXCEPTIONS_PROPAGATE", "DEBUG_PROPAGATE_EXCEPTIONS", "True", "False"),
    ("CLIENT_SIDE_SESSION", "SESSION_ENGINE", "'django.contrib.sessions.backends.signed_cookies'",
     "'django.contrib.sessions.backends.db'"),
    ("SESSION_DOMAIN_SCOPE", "SESSION_COOKIE_DOMAIN", "'.example.org'", "None"),
    ("LITERAL_FALLBACK_KEY", "SECRET_KEY_FALLBACKS", "['private-marker']", "[env('OLD_KEY')]"),
    ("EMAIL_TO_CONSOLE", "EMAIL_BACKEND", "'django.core.mail.backends.console.EmailBackend'",
     "'django.core.mail.backends.smtp.EmailBackend'"),
    ("CORS_ALLOW_ALL", "CORS_ALLOW_ALL_ORIGINS", "True", "False"),
    ("CORS_REGEX_ALL", "CORS_ALLOWED_ORIGIN_REGEXES", "['.*']", "['^https://example[.]org$']"),
    ("DRF_PUBLIC_DEFAULT", "REST_FRAMEWORK", "{'DEFAULT_PERMISSION_CLASSES':['rest_framework.permissions.AllowAny']}",
     "{'DEFAULT_PERMISSION_CLASSES':['rest_framework.permissions.IsAuthenticated']}"),
    ("DRF_NO_AUTHENTICATION", "REST_FRAMEWORK", "{'DEFAULT_AUTHENTICATION_CLASSES':()}",
     "{'DEFAULT_AUTHENTICATION_CLASSES':['rest_framework.authentication.SessionAuthentication']}"),
    ("JWT_LITERAL_SIGNING_KEY", "SIMPLE_JWT", "{'SIGNING_KEY':'private-marker'}", "{'SIGNING_KEY':env('KEY')}"),
    ("JWT_ROTATION_NO_BLACKLIST", "SIMPLE_JWT", "{'ROTATE_REFRESH_TOKENS':True,'BLACKLIST_AFTER_ROTATION':False}",
     "{'ROTATE_REFRESH_TOKENS':False,'BLACKLIST_AFTER_ROTATION':False}"),
    ("JWT_INACTIVE_USERS", "SIMPLE_JWT", "{'CHECK_USER_IS_ACTIVE':False}", "{'CHECK_USER_IS_ACTIVE':True}"),
)


class DjangoWebSettingsTests(unittest.TestCase):
    def test_literal_pairs(self):
        self.assertEqual(len(WEB_GUIDANCE), 25)
        self.assertEqual(set(WEB_GUIDANCE), {"SRC.DJANGO." + row[0] for row in _CASES})
        for suffix, key, bad, good in _CASES:
            with self.subTest(suffix=suffix):
                code, report = scan_text("settings.py", _PREFIX + f"{key} = {bad}\n")
                self.assertFalse(report["incomplete"])
                self.assertNotIn("private-marker", str(report))
                self.assertEqual([(i["rule"], i["line"]) for i in report["findings"]],
                                 [("SRC.DJANGO." + suffix, 2)])
                self.assertEqual(code, int(report["findings"][0]["severity"] == "high"))
                code, report = scan_text("settings.py", _PREFIX + f"{key} = {good}\n")
                self.assertEqual((code, report["incomplete"], report["findings"]), (0, False, []))

    def test_scoping_and_overrides(self):
        for name, body in (
            ("other.py", _PREFIX + "CORS_ALLOW_ALL_ORIGINS = True"),
            ("settings.py", "CORS_ALLOW_ALL_ORIGINS = True"),
            ("settings/dev.py", _PREFIX + "CORS_ALLOW_ALL_ORIGINS = True"),
            ("settings.py", _PREFIX + "CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_ALL_ORIGINS = get_policy()"),
            ("settings.py", _PREFIX + "SIMPLE_JWT = {'CHECK_USER_IS_ACTIVE': False, **policy}"),
            ("settings.py", _PREFIX + "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': [custom]}"),
            ("settings.py", _PREFIX + "CSRF_COOKIE_SAMESITE = 'None'\nCSRF_USE_SESSIONS = True"),
        ):
            with self.subTest(name=name, body=body):
                code, report = scan_text(name, body)
                self.assertEqual((code, report["incomplete"], report["findings"]), (0, False, []))
