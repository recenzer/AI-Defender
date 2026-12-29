"""Review selected PHP settings captured from one web request context.

The collector and the operator supply production, transport, and native
session context. They are not verified here. Capture effective INI strings
from the application SAPI, not the CLI or static INI defaults. Map false
from an unavailable ini_get directive to null. This check does not attest
the running process, proxy, headers, session handlers, or PHP release.
"""

import re

from .model import Finding


_FIELDS = {"version", "production", "sapi", "https_only", "native_sessions", "ini"}
_WEB_SAPIS = ("apache2handler", "cgi-fcgi", "fpm-fcgi", "litespeed")
_INI_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z", re.ASCII)
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_ON = frozenset({"1", "on", "yes", "true"})
_OFF = frozenset({"0", "off", "no", "false", "none", ""})


def _invalid() -> ValueError:
    return ValueError("Invalid or unsupported PHP runtime snapshot.")


def _validate(data: dict) -> dict:
    if (type(data) is not dict or set(data) != _FIELDS
            or type(data["version"]) is not int or data["version"] != 1
            or type(data["production"]) is not bool
            or type(data["sapi"]) is not str or data["sapi"] not in _WEB_SAPIS):
        raise _invalid()
    for field in ("https_only", "native_sessions"):
        if data[field] is not None and type(data[field]) is not bool:
            raise _invalid()
    ini = data["ini"]
    if type(ini) is not dict or len(ini) > 32:
        raise _invalid()
    for name, value in ini.items():
        if type(name) is not str or not _INI_NAME.fullmatch(name):
            raise _invalid()
        if value is not None and (type(value) is not str or len(value) > 256 or _CONTROL.search(value)):
            raise _invalid()
    return ini


def _finding(rule: str, severity: str, message: str, remediation: str) -> Finding:
    return Finding(rule, severity, "php-snapshot", 1, message, remediation)


class _Review:
    def __init__(self, ini: dict):
        self.ini = ini
        self.findings: list[Finding] = []
        self.incomplete = False

    def enabled(self, name: str, *, stdout_allowed: bool = False) -> bool | None:
        raw = self.ini.get(name)
        if raw is not None:
            value = raw.strip().lower()
            if value in _ON or (stdout_allowed and value == "stdout"):
                return True
            if value in _OFF:
                return False
        # In particular, PHP's special stderr setting is SAPI dependent.
        self.incomplete = True
        return None

    def report(self, rule: str, severity: str, message: str, remediation: str) -> None:
        self.findings.append(_finding(rule, severity, message, remediation))


def _core_checks(review: _Review) -> None:
    if review.enabled("display_errors", stdout_allowed=True):
        review.report("PHP-DISPLAY-ERRORS", "high",
                      "This production snapshot has PHP runtime error output enabled.",
                      "Disable display_errors and route error details to a protected log.")
    if review.enabled("display_startup_errors"):
        review.report("PHP-DISPLAY-STARTUP-ERRORS", "medium",
                      "This production snapshot explicitly enables PHP startup error display.",
                      "Disable display_startup_errors and review startup diagnostics in protected logs.")
    if review.enabled("log_errors") is False:
        review.report("PHP-ERROR-LOGGING-OFF", "low",
                      "PHP error logging is disabled in this production snapshot.",
                      "Enable protected error logging or verify the production error collection mechanism.")
    if review.enabled("allow_url_include") and review.enabled("allow_url_fopen"):
        review.report("PHP-URL-INCLUDE-ENABLED", "high",
                      "Both INI settings required for PHP URL-aware includes are enabled.",
                      "Disable allow_url_include and load executable code only from trusted deployment files.")
    if review.ini.get("expose_php") is not None and review.enabled("expose_php"):
        review.report("PHP-VERSION-HEADER-ENABLED", "low",
                      "This production runtime enables PHP version advertising.",
                      "Disable expose_php where version advertisement is unnecessary and verify the actual HTTP headers.")
    if review.ini.get("zend.exception_ignore_args") is not None and review.enabled("zend.exception_ignore_args") is False:
        review.report("PHP-EXCEPTION-ARGUMENTS-RETAINED", "medium",
                      "PHP keeps function arguments in exception traces in this production runtime.",
                      "Enable zend.exception_ignore_args and sanitize custom logs and diagnostic output.")


def _session_checks(review: _Review, https_only: bool | None) -> None:
    if review.enabled("session.use_strict_mode") is False:
        review.report("PHP-SESSION-STRICT-MODE-OFF", "medium",
                      "This native session configuration explicitly disables strict session ID mode.",
                      "Enable session.use_strict_mode and verify that custom save handlers validate IDs.")
    if review.enabled("session.use_only_cookies") is False:
        review.report("PHP-SESSION-NONCOOKIE-IDS", "medium",
                      "This native session configuration allows sources other than cookies for session IDs.",
                      "Use only cookies to transport native session IDs.")
    if review.enabled("session.use_trans_sid"):
        review.report("PHP-SESSION-TRANSPARENT-ID", "medium",
                      "This native session configuration explicitly enables transparent session IDs.",
                      "Disable session.use_trans_sid and keep session IDs out of URLs.")

    cookies = review.enabled("session.use_cookies")
    if cookies is False:
        review.report("PHP-SESSION-COOKIES-OFF", "medium",
                      "This native session configuration explicitly disables session cookies.",
                      "Use native session cookies and verify how the application transports session IDs.")
    if cookies is not True:
        return
    cookie_domain = review.ini.get("session.cookie_domain")
    if cookie_domain and re.fullmatch(r"\.?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", cookie_domain.strip()):
        review.report("PHP-SESSION-COOKIE-DOMAIN-SHARED", "low",
                      "This native session configuration sets a Domain attribute, which can include subdomains.",
                      "Use a host-only session cookie unless related hosts are trusted to share it.")
    if https_only is None:
        review.incomplete = True
    if https_only is not True:
        return
    if review.enabled("session.cookie_secure") is False:
        review.report("PHP-SESSION-COOKIE-SECURE-OFF", "high",
                      "This HTTPS-only production snapshot has native session cookies with Secure disabled.",
                      "Enable session.cookie_secure and confirm the emitted cookie includes Secure.")
    if review.enabled("session.cookie_httponly") is False:
        review.report("PHP-SESSION-COOKIE-HTTPONLY-OFF", "medium",
                      "This HTTPS-only production snapshot has native session cookies with HttpOnly disabled.",
                      "Enable session.cookie_httponly and confirm the emitted cookie includes HttpOnly.")


def check_php_snapshot(data: dict) -> list[Finding]:
    """Return sanitized findings for one explicitly identified web snapshot."""
    ini = _validate(data)
    if not data["production"]:
        return []

    review = _Review(ini)
    _core_checks(review)
    if data["native_sessions"] is True:
        _session_checks(review, data["https_only"])
    elif data["native_sessions"] is None:
        review.incomplete = True
    if review.incomplete:
        review.report("PHP-SNAPSHOT-COVERAGE-GAP", "low",
                      "Some PHP settings or required context for these checks could not be determined.",
                      "Capture the selected effective settings in the web request context and verify the missing controls.")
    return review.findings
