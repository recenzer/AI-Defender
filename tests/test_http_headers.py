"""Paired passive header checks using synthetic snapshots via the CLI."""

import json
from pathlib import Path
import tempfile
import unittest

from aidefender.http_headers import GUIDANCE
from release_fixtures import invoke

_CREDENTIALS = ("Access-Control-Allow-Credentials", "true")
_ORIGIN = "https://private-marker.invalid"
_CASES = (
    ("REFERRER-INVALID", "Referrer-Policy", "unknown", "no-referrer"),
    ("REFERRER-FULL", "Referrer-Policy", "same-origin, unsafe-url, unknown", "unsafe-url, same-origin"),
    ("COOP-INVALID", "Cross-Origin-Opener-Policy", "same-site", 'same-origin; report-to="one,two"'),
    ("COEP-INVALID", "Cross-Origin-Embedder-Policy", "require", "credentialless"),
    ("CORP-INVALID", "Cross-Origin-Resource-Policy", "same-origin, cross-origin", "same-site"),
    ("CORS-MULTIPLE-ORIGINS", "Access-Control-Allow-Origin", f"{_ORIGIN}, *", _ORIGIN),
    ("CORS-CREDENTIALS-WILDCARD", "Access-Control-Allow-Origin", "*", _ORIGIN, _CREDENTIALS),
    ("CORS-CREDENTIALS-INVALID", "Access-Control-Allow-Credentials", "True", "true"),
    ("CORS-METHODS-WILDCARD", "Access-Control-Allow-Methods", "GET, *", "GET", _CREDENTIALS),
    ("CORS-HEADERS-WILDCARD", "Access-Control-Allow-Headers", "*", "X-Request", _CREDENTIALS),
    ("CORS-EXPOSE-WILDCARD", "Access-Control-Expose-Headers", "*", "X-Response", _CREDENTIALS),
    ("CORS-FORBIDDEN-METHOD", "Access-Control-Allow-Methods", "GET, TRACE", "GET, POST"),
    ("CORS-INSECURE-ORIGIN", "Access-Control-Allow-Origin", "http://private-marker.invalid", _ORIGIN, _CREDENTIALS),
    ("CACHE-NO-STORE-ARGUMENT", "Cache-Control", "No-Store=true", "no-store"),
    ("CACHE-AGE-INVALID", "Cache-Control", "s-maxage=-10", 's-maxage="10"'),
    ("CACHE-AGE-REPEATED", "Cache-Control", "max-age=20", 's-maxage=10, ext="a,max-age=20"', ("cache-control", "max-age=5")),
    ("MIME-CONFLICT", "Content-Type", "application/json", "text/plain", ("content-type", "text/plain")),
    ("FRAME-CONFLICT", "X-Frame-Options", "sameorigin", "deny", ("X-Frame-Options", "DENY")),
    ("FRAME-ALLOW-FROM", "X-Frame-Options", f"ALLOW-FROM {_ORIGIN}", "DENY"),
    ("XSS-FILTER", "X-XSS-Protection", "1; mode=block", "0"),
    ("LEGACY-CROSS-DOMAIN-ALL", "X-Permitted-Cross-Domain-Policies", "all", "master-only"),
    ("TIMING-PUBLIC", "Timing-Allow-Origin", f"{_ORIGIN}, *", _ORIGIN),
    ("PERMISSIONS-CAMERA", "Permissions-Policy", "camera=*", "camera=*, camera=()"),
    ("PERMISSIONS-MICROPHONE", "Permissions-Policy", "camera=(), microphone=*", "microphone=(self)"),
    ("PERMISSIONS-GEOLOCATION", "Permissions-Policy", "geolocation=*", 'geolocation=("https://*.example.invalid")'),
)


class HeaderChecks(unittest.TestCase):
    def run_snapshot(self, *fields):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "headers.json")
            data = {"scheme": "https", "status": 200,
                    "headers": [("Strict-Transport-Security", "max-age=300"), *fields]}
            path.write_text(json.dumps(data), encoding="utf-8")
            code, out, err = invoke("http-snapshot", path)
            self.assertEqual((code, err), (0, ""))
            self.assertNotIn("private-marker", out)
            return [(f["rule"], f["line"]) for f in json.loads(out)["findings"]]

    def test_pairs(self):
        self.assertEqual(len(GUIDANCE), 25)
        self.assertEqual(set(GUIDANCE), {"HTTP-" + case[0] for case in _CASES})
        for suffix, name, bad, good, *context in _CASES:
            with self.subTest(rule=suffix):
                self.assertEqual(self.run_snapshot(*context, (name, bad)), [("HTTP-" + suffix, len(context) + 2)])
                self.assertEqual(self.run_snapshot(*context, (name, good)), [])

    def test_presence_projection_and_public_cors(self):
        self.assertEqual(self.run_snapshot(
            ("Cross-Origin-Opener-Policy", "present"), ("Cross-Origin-Embedder-Policy", "present"),
            ("Cross-Origin-Resource-Policy", "present"), ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Methods", "*"), ("Access-Control-Expose-Headers", "*"),
            ("Access-Control-Allow-Headers", "*")), [])

    def test_repeated_headers_keep_first_evidence(self):
        self.assertEqual(self.run_snapshot(
            ("Access-Control-Allow-Origin", _ORIGIN), ("Access-Control-Allow-Origin", _ORIGIN),
            ("Access-Control-Allow-Origin", "*")), [("HTTP-CORS-MULTIPLE-ORIGINS", 3)])
