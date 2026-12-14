"""Paired vulnerable and corrected inputs to track misses and false alarms."""
import unittest

from aidefender.config import scan_config
from aidefender.http_checks import check_http_snapshot
from test_http_checks import fixture


class ScanAccuracy(unittest.TestCase):
    def assert_pair(self, rule, unsafe, corrected):
        self.assertIn(rule, {item.rule for item in unsafe}, "missed the configured behavior")
        self.assertNotIn(rule, {item.rule for item in corrected}, "flagged the corrected configuration")

    def test_compose_pairs(self):
        cases = [
            ("PRIVILEGED", "privileged: true", "privileged: false"),
            ("PRIVILEGED", "build:\n  privileged: true", "build:\n  privileged: false"),
            ("HOST-NAMESPACE", "pid: host", "pid: private"),
            ("HOST-NAMESPACE", "network_mode: host", "network_mode: bridge"),
            ("DOCKER-SOCKET", "volumes:\n  - /var/run/docker.sock:/api.sock", "volumes:\n  - cache:/api.sock"),
            ("SYS-ADMIN", "cap_add:\n  - SYS_ADMIN", "cap_add:\n  - NET_BIND_SERVICE"),
            ("SECCOMP-OFF", "security_opt:\n  - seccomp=unconfined", "security_opt:\n  - seccomp=restricted.json"),
            ("SENSITIVE-PORT-PUBLISHED", "ports:\n  - '6379:6379'", "ports:\n  - '127.0.0.1:6379:6379'"),
        ]

        def scan(block):
            text = "services:\n  app:\n    " + block.replace("\n", "\n    ") + "\n"
            return scan_config("compose.yaml", text)

        for rule, unsafe, corrected in cases:
            with self.subTest(rule=rule, unsafe=unsafe):
                self.assert_pair("CFG-COMPOSE-" + rule, scan(unsafe), scan(corrected))

    def test_action_and_workflow_pairs(self):
        sha = "a" * 40
        digest = "b" * 64
        workflow = ".github/workflows/test.yml"
        action = ".github/actions/check/action.yml"
        steps = "jobs:\n  build:\n    steps:\n      - uses: {}"
        composite = "runs:\n  using: composite\n  steps:\n    - uses: {}"
        cases = [
            (workflow, "WRITE-ALL", "permissions: write-all", "permissions: read-all"),
            (workflow, "WRITE-ALL", "jobs:\n  build:\n    permissions: write-all",
             "jobs:\n  build:\n    permissions: {}"),
            (workflow, "MUTABLE-ACTION", steps.format("actions/checkout@v4"), steps.format(f"actions/checkout@{sha}")),
            (workflow, "MUTABLE-ACTION", steps.format("org/action@main"), steps.format("./.github/actions/check")),
            (workflow, "MUTABLE-ACTION", "jobs:\n  call:\n    uses: org/repo/.github/workflows/test.yml@main",
             f"jobs:\n  call:\n    uses: org/repo/.github/workflows/test.yml@{sha}"),
            (workflow, "MUTABLE-ACTION", steps.format("docker://alpine:latest"), steps.format(f"docker://alpine@sha256:{digest}")),
            (action, "MUTABLE-ACTION", composite.format("org/action@main"), composite.format(f"org/action@{sha}")),
            (action, "MUTABLE-ACTION", composite.format("docker://alpine:latest"),
             composite.format(f"docker://alpine@sha256:{digest}")),
        ]
        for path, rule, unsafe, corrected in cases:
            with self.subTest(rule=rule, unsafe=unsafe):
                self.assert_pair("CFG-GHA-" + rule, scan_config(path, unsafe), scan_config(path, corrected))

    def test_http_header_pairs(self):
        csp = "Content-Security-Policy"
        frame_rule = "HTTP-HTML-FRAME-OMISSION"
        cases = [
            (frame_rule, [(csp, "frame-ancestors *")], [(csp, "frame-ancestors 'self'")]),
            (frame_rule, [(csp, "frame-ancestors https://*")], [(csp, "frame-ancestors https://localhost:8443")]),
            (frame_rule, [(csp, "frame-ancestors bogus!example.com")], [(csp, "frame-ancestors *.example.com")]),
            (frame_rule, [(csp, "default-src 'none'")], [(csp, "frame-ancestors 'none'")]),
            (frame_rule, [("Content-Security-Policy-Report-Only", "frame-ancestors 'none'")],
             [("X-Frame-Options", "SAMEORIGIN")]),
            ("HTTP-HTML-CSP-OMISSION", [("Content-Security-Policy-Report-Only", "default-src 'self'")],
             [(csp, "default-src 'self'")]),
            ("HTTP-HTML-CSP-UNSAFE-INLINE", [(csp, "script-src 'unsafe-inline'")],
             [(csp, "script-src 'nonce-abcdef'")]),
            ("HTTP-HTML-NOSNIFF-OMISSION", [("X-Content-Type-Options", "invalid")],
             [("X-Content-Type-Options", "nosniff")]),
        ]

        def scan(fields):
            return check_http_snapshot(fixture([("Content-Type", "text/html"), *fields]))

        for rule, unsafe, corrected in cases:
            with self.subTest(rule=rule, unsafe=unsafe):
                self.assert_pair(rule, scan(unsafe), scan(corrected))
