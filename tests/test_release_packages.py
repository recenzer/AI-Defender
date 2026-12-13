"""Paired ordinary scan checks for package manager settings."""

import unittest

from release_fixtures import check_pair, scan_text


class PackageConfigTests(unittest.TestCase):
    def test_explicit_build_and_install_settings(self):
        for rule, name, bad, good, missing in [
            ("CFG-PACKAGE-TLS-VERIFY-OFF", ".npmrc", "strict-ssl=false", "strict-ssl=true", "strict-ssl="),
            ("CFG-PACKAGE-TLS-VERIFY-OFF", ".yarnrc.yml", "enableStrictSsl: false", "enableStrictSsl: true", "enableStrictSsl:"),
            ("CFG-PACKAGE-HTTP-REGISTRY", ".npmrc", "@work:registry=http://pkgs.test/",
             "@work:registry=https://pkgs.test/", "@work:registry="),
            ("CFG-YARN-CHECKSUM-IGNORE", ".yarnrc.yml", "checksumBehavior: ignore",
             "checksumBehavior: throw", "checksumBehavior:"),
            ("CFG-PACKAGE-UNVERIFIED-HOST", "pip.conf", "[global]\ntrusted-host =\n  repo.example.test",
             "[global]\ncert=/trusted/ca.pem", "[global"),
            ("CFG-PACKAGE-UNVERIFIED-HOST", "uv.toml", 'allow-insecure-host = ["repo.test:8080"]',
             'allow-insecure-host = []', 'allow-insecure-host = ['),
            ("CFG-PACKAGE-UNVERIFIED-HOST", "pyproject.toml", '[tool.uv]\nallow-insecure-host=["pkg.test"]',
             '[tool.uv]\nallow-insecure-host=[]', '[tool.uv]\nallow-insecure-host=2'),
            ("CFG-PIP-MULTIPLE-INDEXES", "pip.ini", "[install]\nextra-index-url = https://pypi.example.org/simple",
             "[install]\nindex-url=https://pypi.example.org/simple", "[install]\nextra-index-url = http://"),
        ]:
            check_pair(self, rule, name, bad, good, missing=missing)

    def test_scoping_loopback_and_overrides(self):
        for name, value in [
            (".npmrc", "# strict-ssl=false\nstrict-ssl=false\nstrict-ssl=true\nregistry=http://127.0.0.1:5000"),
            (".npmrc", "registry=https://repo.example.test/\n//repo.example.test/:_authToken=$" + "{NPM_TOKEN}"),
            (".yarnrc.yml", "plugin:\n  checksumBehavior: ignore\n# enableStrictSsl: false"),
            ("pip.ini", "[install]\nno-index = true\nextra-index-url = https://other.test"),
            ("pip.ini", "[install]\nextra-index-url = https://pypi.org/simple/"),
            ("pip.conf", "[help]\ntrusted-host = other.test"),
            ("uv.toml", 'allow-insecure-host=["[::1]:8000", "localhost"]'),
            ("pyproject.toml", '[tool.other]\nallow-insecure-host=["host.example"]'),
        ]:
            with self.subTest(name=name):
                code, report = scan_text(name, value)
                self.assertEqual((code, report["findings"]), (0, []))

    def test_does_not_echo_registry_identity(self):
        code, report = scan_text(".npmrc", "registry=http://fixture-user:fixture-password@example.test")
        self.assertEqual(code, 1)
        self.assertNotIn("fixture-", str(report))

    def test_pip_inherits_global_and_honors_command_override(self):
        for text in (
            "[global]\nno-index = true\n[install]\nextra-index-url = https://backup.invalid/simple\n",
            "[global]\nno-index = T\n[install]\nextra-index-url = https://backup.invalid/simple\n",
            "[global]\nindex-url = https://repo.invalid/simple\n[install]\nextra-index-url = https://repo.invalid/simple\n",
            "[global]\nextra-index-url = https://backup.invalid/simple\n"
            "[install]\nextra-index-url =\n[download]\nno-index = true\n[wheel]\nno-index = true\n",
        ):
            with self.subTest(text=text):
                code, report = scan_text("pip.ini", text)
                self.assertEqual((code, report["findings"], report["input_gaps"]), (0, [], []))
        text = "[global]\nno-index = true\nextra-index-url = https://backup.invalid/simple\n[install]\nno-index = false\n"
        code, report = scan_text("pip.ini", text)
        self.assertEqual(code, 0)
        self.assertEqual([item["rule"] for item in report["findings"]], ["CFG-PIP-MULTIPLE-INDEXES"])
        self.assertEqual(report["input_gaps"], [])

    def test_npm_alternative_numeric_host_is_incomplete(self):
        for host in ("127.1", "0177.0.0.1", "0x7f000001"):
            with self.subTest(host=host):
                code, report = scan_text(".npmrc", f"registry=http://{host}:8080/")
                self.assertEqual((code, report["findings"]), (2, []))
                self.assertEqual([item["rule"] for item in report["input_gaps"]], ["SCAN.INPUT.INCOMPLETE"])

    def test_root_flow_yaml_is_not_assumed_safe(self):
        for body in ("{checksumBehavior: ignore}", "--- {enableStrictSsl: false}", "# settings\n{a: 1}"):
            with self.subTest(body=body):
                code, report = scan_text(".yarnrc.yml", body)
                self.assertEqual((code, report["findings"]), (2, []))
                self.assertEqual([x["rule"] for x in report["input_gaps"]], ["SCAN.INPUT.INCOMPLETE"])

    def test_npm_comments_and_whitespace(self):
        code, report = scan_text(".npmrc", "strict-ssl=false \t ; config\nregistry=https://example.test/#id")
        self.assertEqual((code, report["input_gaps"]), (1, []))
        self.assertEqual([x["rule"] for x in report["findings"]], ["CFG-PACKAGE-TLS-VERIFY-OFF"])
        code, report = scan_text(".npmrc", "registry=https://example.test/" + " " * 20000 + "invalid")
        self.assertEqual((code, report["findings"]), (2, []))
