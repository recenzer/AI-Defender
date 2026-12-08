import json
import unittest

from aidefender.project_risk import scan_project_risk


class ProjectRiskTests(unittest.TestCase):
    def test_codex_explicit_full_access_without_approval(self):
        examples = (
            'approval_policy = "never"\nsandbox_mode = "danger-full-access"',
            'approval_policy = "never"\ndefault_permissions = ":danger-full-access"',
            '[profiles.fixture]\napproval_policy = "never"\nsandbox_mode = "danger-full-access"',
        )
        for sample in examples:
            with self.subTest(sample=sample):
                result, = scan_project_risk(r"nested\.codex\config.toml", sample)
                self.assertEqual(result.rule, "AGENT.CODEX.UNSANDBOXED_NO_APPROVAL")
                self.assertEqual(result.severity, "high")
                self.assertEqual(result.line, 1)

    def test_codex_does_not_infer_controls_or_combine_unrelated_scopes(self):
        samples = (
            'approval_policy = "never"\nsandbox_mode = "workspace-write"',
            'approval_policy = "on-request"\nsandbox_mode = "danger-full-access"',
            'sandbox_mode = "danger-full-access"\n[profiles.fixture]\napproval_policy = "never"',
            '# sandbox_mode = "danger-full-access"\napproval_policy = "never"',
        )
        for sample in samples:
            self.assertFalse(scan_project_risk(".codex/config.toml", sample))
        self.assertFalse(scan_project_risk("docs/config.toml", samples[0]))

    def test_claude_detects_both_shells_and_accounts_for_strict_bash_sandbox(self):
        sample = json.dumps({
            "permissions": {"allow": ["Bash(*)", "PowerShell"]},
            "sandbox": {"enabled": True, "allowUnsandboxedCommands": False},
        })
        results = scan_project_risk(".claude/settings.local.json", sample)
        self.assertEqual([(result.rule, result.severity) for result in results], [
            ("AGENT.CLAUDE.BROAD_BASH", "medium"),
            ("AGENT.CLAUDE.BROAD_POWERSHELL", "high"),
        ])

    def test_claude_ignores_narrow_approvals_or_broad_approval_overridden_in_same_file(self):
        for permissions in (
            {"allow": ["Bash(git status *)"]},
            {"allow": ["Bash(*)"], "ask": ["Bash"]},
            {"allow": ["PowerShell"], "deny": ["*"]},
        ):
            self.assertFalse(scan_project_risk(".claude/settings.json", json.dumps({
                "permissions": permissions,
            })))

    def test_claude_does_not_echo_command_and_respects_hook_disable_flag(self):
        settings = {"hooks": {
            "SessionStart": [{"hooks": [{"type": "command", "command": "private fixture command"}]}],
        }}
        finding, = scan_project_risk(".claude/settings.json", json.dumps(settings))
        self.assertEqual(finding.rule, "AGENT.CLAUDE.STARTUP_COMMAND")
        self.assertNotIn("private fixture command", repr(finding))
        settings["disableAllHooks"] = True
        self.assertFalse(scan_project_risk(".claude/settings.json", json.dumps(settings)))

    def test_opencode_applies_last_catch_all_and_accepts_real_jsonc(self):
        sample = """{
          /* A scoped deny does not replace the catch-all. */
          "$schema": "https://opencode.ai/config.json",
          "permissions": [
            {"action":"*", "resource":"*", "effect":"ask"},
            {"action":"shell", "resource":"*", "effect":"allow"}, // keep this
            {"action":"shell", "resource":"git status", "effect":"deny"},
          ],
        }"""
        finding, = scan_project_risk("opencode.jsonc", sample)
        self.assertEqual(finding.rule, "AGENT.OPENCODE.BROAD_SHELL")
        for later in (
            {"permissions": [
                {"action": "shell", "resource": "*", "effect": "allow"},
                {"action": "shell", "resource": "*", "effect": "deny"},
            ]},
            {
                "permissions": [{"action": "shell", "resource": "*", "effect": "allow"}],
                "policies": [{"action": "tool.use", "resource": "shell:*", "effect": "deny"}],
            },
        ):
            self.assertFalse(scan_project_risk("opencode.json", json.dumps(later)))

    def test_malformed_or_oversized_audited_settings_have_an_explicit_finding(self):
        cases = (
            (".claude/settings.json", '{"permissions":{},"permissions":{}}'),
            (".claude/settings.json", '{"permissions":{"allow":[false]}}'),
            (".claude/settings.json", json.dumps({"permissions": {"allow": ["Bash"] * 257}})),
            ("opencode.jsonc", '{"permissions":[,]}'),
            ("opencode.jsonc", '{"permissions": []} /*'),
            (".codex/config.toml", " " * (256 * 1024 + 1)),
        )
        for path, sample in cases:
            with self.subTest(path=path):
                finding, = scan_project_risk(path, sample)
                self.assertEqual(finding.rule, "AGENT.CONFIG.UNINSPECTED")
        self.assertFalse(scan_project_risk("settings.json", '{"permissions":{"allow":["Bash"]}}'))
