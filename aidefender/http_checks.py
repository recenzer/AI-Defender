"""Check selected security headers in a captured HTTP response, entirely offline.

A snapshot describes one response, not the effective policy of a site or browser.
It cannot establish TLS properties, HSTS preload, parent policies, content/body
policies, intermediary behavior, other routes, or the absence of vulnerabilities.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import TypeAlias

from .model import Finding
from .http_csp import check_csp
from .http_headers import check_headers

_HEADER_COUNT = 256
_HEADER_NAME_LENGTH = 128
_HEADER_VALUE_LENGTH = 8192
_SESSION_NAMES = 64
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z", re.ASCII)
_UNSAFE_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_COOKIE_FOLD = re.compile(r",[ \t]*[!#$%&'*+.^_`|~0-9A-Za-z-]+[ \t]*=")
_DIGITS = re.compile(r"[0-9]+\Z")
_HTML_TYPES = {"text/html", "application/xhtml+xml"}
_CSP_DIRECTIVES = frozenset({
    "base-uri", "child-src", "trusted-types", "connect-src", "default-src", "font-src", "form-action", "frame-ancestors",
    "frame-src", "img-src", "manifest-src", "media-src", "object-src", "sandbox",
    "script-src", "script-src-attr", "script-src-elem", "style-src", "style-src-attr",
    "style-src-elem", "worker-src", "upgrade-insecure-requests", "require-trusted-types-for",
})
_CSP_HASH_OR_NONCE = re.compile(r"'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'", re.ASCII)
_CSP_WHITESPACE = re.compile(r"[ \t]+")
_CSP_ALL_HOSTS = frozenset({"*", "http:", "https:", "http://*", "https://*", "http://*:*", "https://*:*"})
_Headers: TypeAlias = dict[str, list[tuple[int, str]]]


def _finding(rule: str, severity: str, line: int, message: str, remediation: str) -> Finding:
    return Finding(rule, severity, "http-snapshot", line, message, remediation)


def _validate(snapshot: dict) -> tuple[str, int, _Headers, set[str], bool, bool]:
    if not isinstance(snapshot, dict) or set(snapshot) - {
        "scheme", "status", "headers", "session_cookie_names", "require_hsts", "block_embedding",
    }:
        raise ValueError("Invalid HTTP snapshot fields.")
    scheme = snapshot.get("scheme")
    status = snapshot.get("status")
    raw_headers = snapshot.get("headers")
    raw_names = snapshot.get("session_cookie_names", [])
    require_hsts = snapshot.get("require_hsts", False)
    block_embedding = snapshot.get("block_embedding", False)
    if type(require_hsts) is not bool or type(block_embedding) is not bool:
        raise ValueError("Invalid HTTP snapshot policy flags.")
    if scheme not in ("http", "https") or type(status) is not int or not 100 <= status <= 599:
        raise ValueError("Invalid HTTP snapshot transport or status.")
    if not isinstance(raw_headers, list) or len(raw_headers) > _HEADER_COUNT:
        raise ValueError("Invalid HTTP snapshot header list.")
    headers = defaultdict(list)
    for line, field in enumerate(raw_headers, start=1):
        if not isinstance(field, (list, tuple)) or len(field) != 2:
            raise ValueError("Invalid HTTP snapshot header field.")
        name, value = field
        if not isinstance(name, str) or len(name) > _HEADER_NAME_LENGTH or not _TOKEN.fullmatch(name):
            raise ValueError("Invalid HTTP snapshot header name.")
        if not isinstance(value, str) or len(value) > _HEADER_VALUE_LENGTH or _UNSAFE_CONTROL.search(value):
            raise ValueError("Invalid HTTP snapshot header value.")
        headers[name.lower()].append((line, value.strip(" \t")))
    if not isinstance(raw_names, list) or len(raw_names) > _SESSION_NAMES or any(
        not isinstance(name, str) or len(name) > _HEADER_NAME_LENGTH or not _TOKEN.fullmatch(name)
        for name in raw_names
    ):
        raise ValueError("Invalid HTTP snapshot session cookie names.")
    return scheme, status, headers, set(raw_names), require_hsts, block_embedding


def _segments(value: str, delimiter: str) -> list[str]:
    """Split header directive lists without splitting a quoted value."""
    pieces = []
    quoted = escaped = False
    start = 0
    for offset, char in enumerate(value):
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted and char == delimiter:
            pieces.append(value[start:offset])
            start = offset + 1
    pieces.append(value[start:])
    return pieces


def _directive(value: str) -> tuple[str, str | None] | None:
    name, separator, argument = value.partition("=")
    name = name.strip(" \t").lower()
    argument = argument.strip(" \t")
    if not _TOKEN.fullmatch(name):
        return None
    if not separator:
        return name, None
    if re.fullmatch(r'"(?:[^"\\]|\\.)*"', argument):
        return name, re.sub(r"\\(.)", r"\1", argument[1:-1])
    return (name, argument) if _TOKEN.fullmatch(argument) else None


def _hsts(headers: _Headers, required: bool) -> list[Finding]:
    fields = headers.get("strict-transport-security", [])
    severity = "high" if required else "medium"
    if not fields:
        return [_finding("HTTP-HSTS-MISSING", severity, 1, "This HTTPS response has no HSTS header.",
                         "Evaluate HSTS for this host and any policy inherited from its parent or preload list.")]
    line, value = fields[0]
    directives = {}
    invalid = False
    for raw in _segments(value, ";"):
        if not raw.strip(" \t"):
            continue
        parsed = _directive(raw)
        if parsed is None or parsed[0] in directives:
            invalid = True
            break
        name, argument = parsed
        directives[name] = argument
    max_age = directives.get("max-age") or ""
    findings = []
    if invalid or not _DIGITS.fullmatch(max_age) or directives.get("includesubdomains") is not None:
        findings.append(_finding("HTTP-HSTS-INVALID", severity, line, "The first HSTS header is malformed.",
                                 "Supply a single HSTS header with one numeric max-age directive."))
    elif not max_age.strip("0"):
        findings.append(_finding("HTTP-HSTS-ZERO", severity, line, "This response directs browsers to clear this host's cached HSTS policy.",
                                 "Confirm this is intentional; otherwise use a positive duration after verifying HTTPS deployment."))
    if len(fields) > 1:
        findings.append(_finding("HTTP-HSTS-REPEATED", "low", fields[1][0], "This response emits multiple HSTS header fields.",
                                 "Emit one HSTS field; user agents process the first one."))
    return findings


def _script_permissions(policy: dict[str, set[str]]) -> dict[str, bool]:
    """Return explicit CSP3 decisions. A missing directive chain is neutral."""
    if "sandbox" in policy and "allow-scripts" not in policy["sandbox"]:
        return dict.fromkeys(("eval", "element", "attribute", "wildcard"), False)

    permissions = {}
    scripts = policy.get("script-src", policy.get("default-src"))
    if scripts is not None:
        # CSP3 always uses script-src or its fallback for JS string evaluation.
        permissions["eval"] = "'unsafe-eval'" in scripts
    for kind, directive in (("element", "script-src-elem"), ("attribute", "script-src-attr")):
        sources = policy.get(directive, scripts)
        if sources is None:
            continue
        dynamic = "'strict-dynamic'" in sources
        permissions[kind] = ("'unsafe-inline'" in sources and not dynamic
                             and not any(_CSP_HASH_OR_NONCE.fullmatch(item) for item in sources))
        if kind == "element":
            permissions["wildcard"] = not dynamic and not sources.isdisjoint(_CSP_ALL_HOSTS)
    return permissions


def _script_findings(allowed: dict[str, int]) -> list[Finding]:
    findings = []
    if "eval" in allowed:
        findings.append(_finding("HTTP-HTML-CSP-UNSAFE-EVAL", "medium", allowed["eval"],
                                 "The enforcing CSP headers allow JavaScript string evaluation via 'unsafe-eval'.",
                                 "Remove 'unsafe-eval' from the script policy and replace runtime code generation."))
    inline = [allowed[name] for name in ("element", "attribute") if name in allowed]
    if inline:
        findings.append(_finding("HTTP-HTML-CSP-UNSAFE-INLINE", "medium", min(inline),
                                 "The enforcing CSP headers allow unrestricted inline script blocks or event handlers.",
                                 "Remove inline handlers and use nonces or hashes for approved script blocks."))
    if "wildcard" in allowed:
        findings.append(_finding("HTTP-HTML-CSP-SCRIPT-WILDCARD", "medium", allowed["wildcard"],
                                 "The enforcing CSP headers allow script elements from arbitrary HTTPS hosts.",
                                 "Replace script wildcards and broad schemes with trusted origins or a nonce-based policy."))
    return findings


# Restrict recognized host sources to HTTP(S) or schemeless names.
_FRAME_HOST = re.compile(r"(?:https?://)?(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.?(?::(?:[0-9]+|\*))?(?:/[^\s,;]*)?",
                         re.IGNORECASE | re.ASCII)
_FRAME_BROAD = re.compile(r"(?:https?://)?\*(?::(?:[0-9]+|\*))?(?:/[^\s,;]*)?", re.IGNORECASE)


def _html(headers: _Headers, block_embedding: bool) -> list[Finding]:
    findings = []
    known_policy = explicit_frames = restrictive_frames = False
    allowed = {}
    blocked = set()
    for line, header in headers.get("content-security-policy", []):
        for policy in header.split(","):
            directives = {}
            for entry in policy.split(";"):
                parts = _CSP_WHITESPACE.split(entry.strip(" \t"))
                if not parts[0] or parts[0].lower() in directives:
                    continue
                name = parts[0].lower()
                directives[name] = {part.lower() for part in parts[1:]}
                known_policy |= name in _CSP_DIRECTIVES
                if name == "frame-ancestors" and parts[1:]:
                    explicit_frames = True
                    sources = directives[name]
                    if not any(item in {"http:", "https:"} or _FRAME_BROAD.fullmatch(item) for item in sources):
                        restrictive_frames |= any(item in {"'none'", "'self'"} or _FRAME_HOST.fullmatch(item)
                                                  for item in sources)
            # Every enforcing policy must permit a behavior. Keep the line of
            # the first explicit grant and intersect inline contexts separately.
            for kind, permitted in _script_permissions(directives).items():
                if permitted:
                    allowed.setdefault(kind, line)
                else:
                    blocked.add(kind)
    findings.extend(_script_findings({kind: line for kind, line in allowed.items() if kind not in blocked}))
    if not known_policy:
        findings.append(_finding("HTTP-HTML-CSP-OMISSION", "low", 1, "This HTML snapshot has no recognized enforcing Content Security Policy header.",
                                 "Configure a suitable enforcing CSP; a report-only header does not block content."))
    frame_values = {
        option.strip().lower()
        for _, field in headers.get("x-frame-options", []) for option in field.split(",")
    }
    xfo_restricts_frames = not explicit_frames and bool(frame_values.intersection({"deny", "sameorigin"}))
    if block_embedding and not _denies_all_framing(headers, explicit_frames, frame_values):
        findings.append(_finding("HTTP-HTML-FRAME-POLICY", "high", 1,
                                 "This HTML snapshot does not enforce the required ban on embedding.",
                                 "Use an enforcing frame-ancestors 'none' policy or an unambiguous X-Frame-Options: DENY."))
    if not restrictive_frames and not xfo_restricts_frames:
        findings.append(_finding("HTTP-HTML-FRAME-OMISSION", "low", 1, "This HTML snapshot has no recognized restrictive framing header.",
                                 "Use CSP frame-ancestors with explicit permitted origins or deny embedding if unneeded."))
    options = headers.get("x-content-type-options", [])
    first = options[0][1].partition(",")[0].strip().lower() if options else ""
    if first != "nosniff":
        findings.append(_finding("HTTP-HTML-NOSNIFF-OMISSION", "low", options[0][0] if options else 1,
                                 "This HTML response does not enable nosniff in its first header value.",
                                 "Send X-Content-Type-Options: nosniff together with the correct Content-Type."))
    return findings


def _denies_all_framing(headers, explicit_frames, frame_values):
    for _, header in headers.get("content-security-policy", []):
        for policy in header.split(","):
            for entry in policy.split(";"):
                parts = entry.split()
                if parts and parts[0].lower() == "frame-ancestors":
                    if parts[1:] == ["'none'"]:
                        return True
                    break
    return not explicit_frames and frame_values == {"deny"}


def _cookies(scheme: str, headers: _Headers, names: set[str]) -> list[Finding]:
    findings = []
    session_issued = False
    protected_scopes = set()
    cross_site_session = False
    for line, field in headers.get("set-cookie", []):
        if _COOKIE_FOLD.search(field):
            if names:
                findings.append(_finding("HTTP-COOKIE-FOLDED", "medium", line, "A Set-Cookie field appears to combine multiple cookies.",
                                         "Capture and send each Set-Cookie field separately; it is not a comma-separated list."))
            continue
        first, *attributes = field.split(";")
        name, separator, cookie_value = first.partition("=")
        name = name.strip(" \t")
        if not separator or not _TOKEN.fullmatch(name):
            continue
        flags = {}
        for attribute in attributes:
            attr_name, _, value = attribute.partition("=")
            flags[attr_name.strip(" \t").lower()] = value.strip(" \t")
        prefix = name.lower().startswith(("__host-", "__secure-"))
        path = flags.get("path", "")
        # Empty Domain is ignored by browsers. A non-absolute Path falls back
        # to a request-derived path, which this header-only capture cannot tell.
        host_scope_invalid = name.lower().startswith("__host-") and (
            bool(flags.get("domain")) or "path" not in flags or (path.startswith("/") and path != "/"))
        if scheme == "https" and prefix and ("secure" not in flags or host_scope_invalid):
            findings.append(_finding("HTTP-COOKIE-PREFIX-ATTRIBUTES", "medium", line,
                                     "A security-prefixed cookie has attributes inconsistent with its prefix.",
                                     "Include Secure and, for __Host- cookies, set Path=/ and omit Domain."))
        if name not in names:
            continue
        # Without a URL, compare only explicit, identical paths and identical domain attributes.
        scope = ((name, flags.get("domain", "").lower().lstrip("."), path, "partitioned" in flags)
                 if path.startswith("/") else None)
        has_value = cookie_value.strip() not in ("", '""')
        age = flags.get("max-age", "")
        if re.fullmatch(r"0+|-[0-9]+", age):
            protected_scopes.discard(scope)
            continue
        session_issued = True
        if scheme == "http":
            findings.append(_finding("HTTP-SESSION-OVER-HTTP", "high", line, "An explicitly identified session cookie is emitted over HTTP.",
                                     "Issue session cookies only in HTTPS responses and redirect before starting a session."))
        elif "secure" not in flags:
            findings.append(_finding("HTTP-SESSION-SECURE-MISSING", "high", line, "An explicitly identified session cookie lacks Secure.",
                                     "Set Secure on the session cookie and serve authenticated requests over HTTPS."))
        if "httponly" not in flags:
            weakened = has_value and "expires" not in flags and scope in protected_scopes
            findings.append(_finding("HTTP-SESSION-HTTPONLY-REMOVED" if weakened else "HTTP-SESSION-HTTPONLY-MISSING",
                                     "high" if weakened else "medium", line,
                                     "A later session cookie drops HttpOnly for the same explicit scope." if weakened else
                                     "An explicitly identified session cookie lacks HttpOnly.",
                                     "Set HttpOnly so scripts cannot directly read the session cookie."))
        protected_scopes.discard(scope)
        if scope is not None and "httponly" in flags and has_value and "expires" not in flags:
            protected_scopes.add(scope)
        same_site = flags.get("samesite", "").lower()
        cross_site_session |= (scheme == "https" and "secure" in flags and same_site == "none"
                               and has_value and "expires" not in flags)
        if same_site not in {"lax", "strict", "none"}:
            findings.append(_finding("HTTP-SESSION-SAMESITE-OMISSION", "low", line, "An explicitly identified session cookie lacks a recognized explicit SameSite policy.",
                                     "Choose SameSite deliberately and enforce CSRF protection as appropriate."))
    if session_issued:
        findings.extend(_session_cache(headers))
    origins = headers.get("access-control-allow-origin", [])
    credentials = headers.get("access-control-allow-credentials", [])
    if cross_site_session and len(origins) == len(credentials) == 1 and origins[0][1] == "null" and credentials[0][1] == "true":
        findings.append(_finding("HTTP-SESSION-CORS-NULL", "high", origins[0][0],
                                 "The response combines an explicit cross-site session cookie and credentialed CORS for a null origin.",
                                 "Use a precise origin allowlist and do not allow credentialed access for null origins."))
    return findings


def _session_cache(headers: _Headers) -> list[Finding]:
    public = None
    private = False
    for line, field in headers.get("cache-control", []):
        for raw in _segments(field, ","):
            parsed = _directive(raw)
            if parsed is None:
                continue
            name, argument = parsed
            if argument is None and name in {"private", "no-store"}:
                private = True
            elif name == "public" and argument is None:
                public = line
    if public is None or private:
        return []
    return [_finding("HTTP-SESSION-CACHE-PUBLIC", "high", public, "A response issuing a known session cookie explicitly permits public caching.",
                     "Prevent shared caching of session-issuing responses and review intermediary behavior.")]


def check_http_snapshot(snapshot: dict) -> list[Finding]:
    """Return fixed, value-free findings from an ordered list of captured fields."""
    scheme, status, headers, names, require_hsts, block_embedding = _validate(snapshot)
    findings = _hsts(headers, require_hsts) if scheme == "https" else []
    media_types = {value.partition(";")[0].strip().lower() for _, value in headers.get("content-type", [])}
    if 200 <= status < 300 and status not in {204, 205} and media_types and media_types <= _HTML_TYPES:
        findings.extend(_html(headers, block_embedding))
        findings.extend(check_csp(headers))
    findings.extend(_cookies(scheme, headers, names))
    findings.extend(check_headers(scheme, status, headers))
    return findings
