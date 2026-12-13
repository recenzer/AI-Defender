import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest

from aidefender.cli import main
from aidefender.ufw_snapshot import check_ufw_snapshot


_PREFIX = (
    "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
    "New profiles: skip\n"
)
_TABLE = "\nTo                         Action      From\n--                         ------      ----\n"


def _snapshot(rows="", incoming="deny"):
    text = _PREFIX.replace("Default: deny (incoming)", f"Default: {incoming} (incoming)")
    return text + (_TABLE + dedent(rows) if rows else "")


class UfwSnapshotTest(unittest.TestCase):
    def test_inactive_and_default_inbound_allow(self):
        inactive, = check_ufw_snapshot("Status: inactive\r\n")
        self.assertEqual((inactive.rule, inactive.severity, inactive.line), ("UFW-INACTIVE", "medium", 1))
        allow, = check_ufw_snapshot(_snapshot(incoming="allow"))
        self.assertEqual((allow.rule, allow.severity, allow.line), ("UFW-DEFAULT-INBOUND-ALLOW", "high", 3))
        self.assertEqual(check_ufw_snapshot(_snapshot(incoming="reject")), [])

    def test_ipv4_ipv6_implicit_direction_and_range(self):
        text = _snapshot("""\
            22/tcp                     ALLOW IN    Anywhere                     # fixture comment
            OpenSSH (v6)               ALLOW       Anywhere (v6)
            203.0.113.17 2374:2376/tcp  ALLOW IN    0.0.0.0/0
            80,6443/tcp (v6)           ALLOW IN    ::/0
            Anywhere on eth0           ALLOW       Anywhere
            """)
        findings = check_ufw_snapshot(text)
        self.assertEqual([(item.rule, item.line) for item in findings], [("UFW-BROAD-ADMIN-ALLOW", n) for n in range(8, 13)])
        messages = " ".join(item.message for item in findings)
        for label in ("SSH", "Docker API", "Kubernetes API", "all destination ports"):
            self.assertIn(label, messages)
        for raw in ("203.0.113.17", "0.0.0.0/0", "fixture comment", "eth0"):
            self.assertNotIn(raw, messages)

    def test_approved_sources_loopback_other_ports_and_directions(self):
        text = _snapshot("""\
            22/tcp                     ALLOW IN    192.0.2.0/24
            22/tcp (v6)                ALLOW IN    2001:db8:0:1::/64
            Unsupported app            ALLOW IN    192.0.2.7
            127.0.0.1 22/tcp           ALLOW IN    Anywhere
            22/tcp (v6) on lo          ALLOW IN    Anywhere (v6)
            22/tcp                     ALLOW FWD   Anywhere
            22/tcp                     ALLOW OUT   Anywhere
            22/tcp                     DENY        Anywhere
            22/tcp                     LIMIT IN    Anywhere
            22/udp                     ALLOW IN    Anywhere
            443/tcp                    ALLOW IN    Anywhere
            22/tcp                     ALLOW IN    Anywhere 40000:40010/tcp
            """)
        self.assertEqual(check_ufw_snapshot(text), [])

    def test_upstream_verbose_layout_accepts_long_ipv6_and_profile_expansion(self):
        text = _PREFIX + "\nTo                         Action      From\n"
        rows = [
            ("2001:db8:abcd:ef01:2345:6789:aaaa:1 22/tcp", "ALLOW IN", "Anywhere (v6)", ""),
            ("22/tcp (OpenSSH (v6))", "ALLOW IN", "Anywhere (v6)", " (log)"),
            ("80,443/tcp (Nginx Full)", "ALLOW IN", "Anywhere", ""),
            ("Anywhere/udp (v6)", "ALLOW IN", "Anywhere/udp (v6)", ""),
        ]
        text += "".join(f"{destination:<26} {action:<12}{source:<26}{extras}\n"
                        for destination, action, source, extras in rows)
        self.assertEqual([(item.rule, item.line) for item in check_ufw_snapshot(text)], [
            ("UFW-BROAD-ADMIN-ALLOW", 7), ("UFW-BROAD-ADMIN-ALLOW", 8),
        ])

    def test_retains_recognized_findings_on_partial_input(self):
        text = _snapshot("""\
            Private app                ALLOW IN    Anywhere
            22/tcp (v6)                ALLOW IN    Anywhere (v6)
            99999/tcp                  ALLOW IN    Anywhere
            """, incoming="allow")
        findings = check_ufw_snapshot(text)
        self.assertEqual({(item.rule, item.line) for item in findings}, {
            ("UFW-DEFAULT-INBOUND-ALLOW", 3), ("UFW-BROAD-ADMIN-ALLOW", 9), ("UFW-SNAPSHOT-INCOMPLETE", 8),
        })
        unsupported, = check_ufw_snapshot("Status: active\n")
        self.assertEqual(unsupported.rule, "UFW-SNAPSHOT-INCOMPLETE")
        self.assertEqual([item.rule for item in check_ufw_snapshot("Status: inactive\n" + text)], [
            "UFW-INACTIVE", "UFW-DEFAULT-INBOUND-ALLOW", "UFW-BROAD-ADMIN-ALLOW", "UFW-SNAPSHOT-INCOMPLETE",
        ])

    def test_cli_status_and_redacted_json(self):
        with TemporaryDirectory() as directory:
            path = Path(directory, "ufw.txt")
            for content, expected in (
                (_snapshot(incoming="allow"), 1), (_snapshot(incoming="deny"), 0),
                (_snapshot(incoming="allow").replace("allow (outgoing)", "broken") + "bad fixture row\n", 2),
            ):
                with self.subTest(expected=expected):
                    path.write_text(content, encoding="utf-8-sig")
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        code = main(["ufw-snapshot", str(path)])
                    self.assertEqual((code, stderr.getvalue()), (expected, ""))
                    report = json.loads(stdout.getvalue())
                    self.assertEqual(bool(report["findings"]), bool(expected))
                    self.assertNotIn("fixture row", stdout.getvalue())
