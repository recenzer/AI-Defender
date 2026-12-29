"""Paired project policy examples. No client, command or server is started."""

import json
import unittest

from release_fixtures import check_pair, scan_text


CLAUDE_PATH = ".claude/settings.json"


def sandbox(**fields):
    return {"sandbox": {"enabled": True, **fields}}


class AgentReleaseTests(unittest.TestCase):
    def test_explicit_approval_bypass_and_workspace_network(self):
        unsafe = {"permissions": {"defaultMode": "bypassPermissions"}}
        fixed = {"permissions": {"defaultMode": "default"}}
        check_pair(self, "AGENT.CLAUDE.BYPASS_DEFAULT_MODE", CLAUDE_PATH, json.dumps(unsafe), json.dumps(fixed),
                   line=1, missing='{"permissions":')
        disabled = {"permissions": {**unsafe["permissions"], "disableBypassPermissionsMode": "disable"}}
        self.assertEqual(scan_text(CLAUDE_PATH, json.dumps(disabled))[1]["findings"], [])

        prefix = 'sandbox_mode = "workspace-write"\n[sandbox_workspace_write]\n'
        check_pair(self, "AGENT.CODEX.WORKSPACE_NETWORK_ACCESS", ".codex/config.toml",
                   prefix + "network_access = true", prefix + "network_access = false", line=1,
                   missing=prefix + "network_access =")
        for config in (prefix.replace("workspace-write", "read-only") + "network_access = true",
                       'default_permissions = ":read-only"\n' + prefix + "network_access = true"):
            self.assertEqual(scan_text(".codex/config.toml", config)[1]["findings"], [])

    def test_explicit_project_permissions(self):
        for suffix, bad, good in [
            ("MCP_AUTO_APPROVE", {"enableAllProjectMcpServers": True}, {"enableAllProjectMcpServers": False}),
            ("BROAD_WEB_FETCH", {"permissions": {"allow": ["WebFetch(domain:*)"]}},
             {"permissions": {"allow": ["WebFetch(domain:docs.example.org)"]}}),
            ("ALL_UNIX_SOCKETS", sandbox(network={"allowAllUnixSockets": True}),
             sandbox(network={"allowAllUnixSockets": False})),
            ("WEAKER_NESTED_SANDBOX", sandbox(enableWeakerNestedSandbox=True), sandbox(enableWeakerNestedSandbox=False)),
            ("WEAKER_NETWORK_ISOLATION", sandbox(enableWeakerNetworkIsolation=True),
             sandbox(enableWeakerNetworkIsolation=False)),
        ]:
            check_pair(self, "AGENT.CLAUDE." + suffix, CLAUDE_PATH, json.dumps(bad), json.dumps(good),
                       line=1, missing='{"sandbox":')

    def test_overrides_and_disabled_settings(self):
        for config in ({"permissions": {"allow": ["WebFetch"], "ask": ["WebFetch(domain:*)"]}},
                       {"permissions": {"allow": ["WebFetch(domain:*)"], "deny": ["WebFetch"]}},
                       {"sandbox": {"enabled": False, "enableWeakerNestedSandbox": True}},
                       {"sandbox": {"enabled": True, "network": {"allowUnixSockets": ["/tmp/example"]}}}):
            self.assertEqual(scan_text(CLAUDE_PATH, json.dumps(config))[1]["findings"], [])
        code, report = scan_text(CLAUDE_PATH, '{"enableAllProjectMcpServers":"true"}')
        self.assertEqual(code, 2)
        self.assertEqual(report["unsupported_policies"], 1)
        self.assertEqual(report["findings"], [])

    def test_mcp_http_endpoints(self):
        for file, key in [(".mcp.json", "mcpServers"), (".vscode/mcp.json", "servers")]:
            def server(url):
                return json.dumps({key: {"local": {"type": "http", "url": url}}})

            marker = "sensitive-fixture"
            unsafe = server("http://tools.example.test:8010/" + marker)
            check_pair(self, "AGENT.MCP.REMOTE_HTTP", file, unsafe, server("https://tools.example.test"),
                       missing=server(None))
            self.assertNotIn(marker, json.dumps(scan_text(file, unsafe)))
            for addr in ["localhost", "127.0.0.1", "[::1]", "[::ffff:127.0.0.1]"]:
                self.assertEqual(scan_text(file, server(f"http://{addr}:4100"))[0], 0)
            for url in ["", "http://", "http://bad:port", "$" + "{BASE_URL}/mcp", "http://[::1"]:
                self.assertEqual(scan_text(file, server(url))[0], 2)
            self.assertEqual(scan_text(file, server("http://localhost.example.test"))[0], 1)
        self.assertEqual(scan_text(".vscode/mcp.json", '// local\n{"servers":{},}')[0], 0)
        self.assertEqual(scan_text("docs/mcp.json", "unrelated")[0], 0)

    def test_opencode_applies_the_last_matching_broad_policy(self):
        deny = {"action": "tool.use", "resource": "shell:*", "effect": "deny"}
        allow = {"action": "*", "resource": "*", "effect": "allow"}
        scoped_deny = {"action": "tool.use", "resource": "shell:fixture", "effect": "deny"}

        def config(*policies):
            return json.dumps({
                "permissions": [{"action": "shell", "resource": "*", "effect": "allow"}],
                "policies": list(policies),
            })

        check_pair(self, "AGENT.OPENCODE.BROAD_SHELL", "opencode.jsonc",
                   config(deny, allow, scoped_deny), config(allow, deny), line=1, missing=config(allow, False))

    def test_codex_remote_http_mcp_respects_enabled_and_loopback(self):
        path = ".codex/config.toml"
        marker = "synthetic-mcp-endpoint"
        url = "http://tools.example.test/" + marker

        def server(endpoint, enabled=""):
            return f'[mcp_servers.fixture]\nurl = "{endpoint}"\n{enabled}'

        unsafe = server(url, "enabled = true\n")
        check_pair(self, "AGENT.MCP.REMOTE_HTTP", path, unsafe, server(url, "enabled = false\n"),
                   line=1, missing=server("http://"))
        default = scan_text(path, server(url))
        self.assertEqual(default[0], 1)
        self.assertEqual([item["rule"] for item in default[1]["findings"]], ["AGENT.MCP.REMOTE_HTTP"])
        self.assertNotIn(marker, json.dumps(default))
        for endpoint in ("http://[::1]:4100", "https://tools.example.test"):
            with self.subTest(endpoint=endpoint):
                code, report = scan_text(path, server(endpoint))
                self.assertEqual((code, report["findings"], report["input_gaps"]), (0, [], []))
        code, report = scan_text(path, server(url, 'enabled = "false"\n'))
        self.assertEqual((code, report["findings"]), (2, []))
        self.assertEqual([item["rule"] for item in report["input_gaps"]], ["AGENT.CONFIG.UNINSPECTED"])

    def test_malformed_mcp_preserves_known_risks(self):
        marker = "synthetic-mcp-endpoint"
        url = "http://tools.example.test/" + marker
        for file, key in [(".mcp.json", "mcpServers"), (".vscode/mcp.json", "servers")]:
            with self.subTest(file=file):
                code, report = scan_text(file, json.dumps({key: {
                    "malformed": False,
                    "fixture": {"type": "http", "url": url},
                }}))
                self.assertEqual(code, 2)
                self.assertEqual([item["rule"] for item in report["findings"]], ["AGENT.MCP.REMOTE_HTTP"])
                self.assertEqual([item["rule"] for item in report["input_gaps"]], ["AGENT.CONFIG.UNINSPECTED"])
                self.assertNotIn(marker, json.dumps(report))

        code, report = scan_text(".codex/config.toml", '\n'.join([
            'sandbox_mode = "danger-full-access"',
            'approval_policy = "never"',
            '[mcp_servers.bad_endpoint]',
            'url = "http://"',
            '[mcp_servers.fixture]',
            f'url = "{url}"',
        ]))
        self.assertEqual(code, 2)
        self.assertCountEqual([item["rule"] for item in report["findings"]], [
            "AGENT.CODEX.UNSANDBOXED_NO_APPROVAL", "AGENT.MCP.REMOTE_HTTP",
        ])
        self.assertEqual([item["rule"] for item in report["input_gaps"]], ["AGENT.CONFIG.UNINSPECTED"])
        self.assertNotIn(marker, json.dumps(report))
