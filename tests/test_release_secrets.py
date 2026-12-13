"""Run only artificial markers through project scanning, never validate them remotely."""

import json
from pathlib import Path
import tempfile
import unittest

from aidefender.secrets import redact_credentials
from release_fixtures import check_pair, invoke, scan_text


def markers():
    return {
        "secret.pypi-token": "pypi-" + "Az1_-" * 17,
        "secret.docker-pat": "dckr_" + "pat_" + "Cd7-" * 6,
        "secret.telegram-bot-token": "1234567890:" + "ab0-D" * 7,
        "secret.sendgrid-key": "SG." + "Az" * 11 + "." + "Cd_" * 14 + "1",
        "secret.slack-webhook": "https://hooks.slack.com/services/" + "T12345678/B12345678/" + "A1" * 12,
        "secret.discord-webhook": "https://discord.com/api/webhooks/" + "123456789" * 2 + "/" + "A_w0" * 17,
    }


class SecretReleaseTests(unittest.TestCase):
    def test_marker_pairs_and_unavailable_file(self):
        for rule, token in markers().items():
            check_pair(self, rule, "app.env", "# fixture\nVALUE=" + token, "VALUE=" + token[:16], line=2)
            with self.subTest(rule=rule):
                self.assertEqual(redact_credentials(">" + token + "<"), ">[redacted-secret]<")
                self.assertNotIn(token, json.dumps(scan_text("app.env", token)))

    def test_telegram_api_url_and_multiple_markers_are_redacted(self):
        url = "https://api.telegram.org/bot" + markers()["secret.telegram-bot-token"] + "/path"
        joined = url + " " + markers()["secret.pypi-token"]
        self.assertEqual(redact_credentials(joined), "https://api.telegram.org/[redacted-secret]/path [redacted-secret]")
        self.assertEqual(len(scan_text("example", joined)[1]["findings"]), 2)

    def test_webhook_hosts_are_case_insensitive_and_redacted(self):
        fixtures = (
            ("secret.slack-webhook", "https://hooks.slack.com", "HTTPS://Hooks.Slack-Gov.COM", "/services/"),
            ("secret.discord-webhook", "https://discord.com", "HTTPS://Canary.DiscordApp.COM", "/api/webhooks/"),
        )
        for rule, host, mixed_host, route in fixtures:
            token = markers()[rule].replace(host, mixed_host, 1)
            corrected = token.replace(route, route.upper(), 1)
            check_pair(self, rule, "app.env", "VALUE=" + token, "VALUE=" + corrected, line=1)
            with self.subTest(rule=rule):
                self.assertEqual(redact_credentials(">" + token + "<"), ">[redacted-secret]<")
                self.assertNotIn(token, json.dumps(scan_text("app.env", token)))

    def test_synthetic_tokens_are_never_printed_in_cli_or_gap_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            key = markers()["secret.docker-pat"]
            project = Path(folder, key, ".claude")
            project.mkdir(parents=True)
            (project / "settings.json").write_text("{", encoding="utf-8")
            for fmt in ("text", "json", "sarif"):
                code, out, err = invoke("scan", folder, "--strict", "--format", fmt)
                self.assertEqual((code, err), (2, ""))
                self.assertNotIn(key, out)
                self.assertIn("redacted-secret", out)
                if fmt == "json":
                    report = json.loads(out)
                    self.assertEqual([x["rule"] for x in report["findings"]], ["secret.credential-in-path"])
                    self.assertEqual([x["rule"] for x in report["input_gaps"]], ["AGENT.CONFIG.UNINSPECTED"])
                if fmt == "sarif":
                    run, = json.loads(out)["runs"]
                    self.assertFalse(run["invocations"][0]["executionSuccessful"])
                    self.assertEqual(len(run["results"]), 1)

    def test_no_readable_files_do_not_produce_clean_strict_scans(self):
        with tempfile.TemporaryDirectory() as folder:
            code, out, err = invoke("scan", folder, "--strict", "--format", "json")
            self.assertEqual((code, err), (2, ""))
            report = json.loads(out)
            self.assertEqual(report["findings"], [])
            self.assertTrue(report["incomplete"])
            self.assertEqual(report["input_gaps"][0]["rule"], "SCAN.INPUT.INCOMPLETE")
