from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest

from aidefender.scan import scan_project
from aidefender.source import scan_source


ALLOWED_HOSTS = "SRC.VITE.ALLOWED_HOSTS_ALL"
OPEN_CORS = "SRC.VITE.CORS_ALL_ORIGINS"
FS_STRICT = "SRC.VITE.FS_STRICT_DISABLED"
FS_DENY_EMPTY = "SRC.VITE.FS_DENY_EMPTY"


class ViteConfigTests(unittest.TestCase):
    def test_project_scan_reports_all_three_options_on_their_lines(self):
        source = dedent('''\
            import { defineConfig as config, loadEnv } from 'vite'
            export default config({
                plugins: [example({ server: { cors: false } })],
                server: {
                    'allowedHosts': true,
                    cors: true,
                    fs: {
                        "strict": false,
                    },
                },
            },)
            ''')
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = root / "app"
            app.mkdir()
            (app / "vite.config.mts").write_text(source, encoding="utf-8")
            (app / "other.config.mts").write_text(source, encoding="utf-8")
            self.assertEqual(
                [(finding.rule, finding.line, finding.severity, finding.path)
                 for finding in scan_project(root).findings],
                [(rule, line, "high", "app/vite.config.mts")
                 for rule, line in ((ALLOWED_HOSTS, 5), (OPEN_CORS, 6), (FS_STRICT, 8))],
            )

    def test_direct_exports_and_typed_literal(self):
        cases = (
            ("vite.config.mjs", "export default { server: { cors: true } }"),
            ("vite.config.ts", "export default { server: { cors: true } } satisfies UserConfig"),
            ("vite.config.cjs", "module.exports = { server: { cors: true } };"),
            ("vite.config.cts", "module.exports = { server: { cors: true } };"),
            (r"app\vite.config.js", "import { defineConfig } from 'vite';\n"
                                   "export default defineConfig({ server: { cors: true } })"),
        )
        for path, source in cases:
            with self.subTest(path=path):
                self.assertEqual([finding.rule for finding in scan_source(path, source)], [OPEN_CORS])

    def test_fixed_values_and_separate_settings_are_ignored(self):
        source = dedent('''\
            import { defineConfig } from 'vite'
            export default defineConfig({
                plugins: [example({ server: { allowedHosts: true, cors: true, fs: { strict: false, deny: [] } },
                                    preview: { allowedHosts: true, cors: true } })],
                preview: { allowedHosts: ['app.example.test'], cors: false, fs: { strict: false, deny: [] } },
                server: {
                    host: true,
                    allowedHosts: ['app.example.test'],
                    cors: { origin: 'https://app.example.test' },
                    fs: { strict: true },
                },
            })
            ''')
        self.assertEqual(scan_source("vite.config.ts", source), [])
        self.assertEqual(scan_source("vite.config.js", "export default { server: { host: true } }"), [])

    def test_preview_and_empty_deny_reported_on_their_exact_lines(self):
        source = dedent('''\
            export default {
                server: { fs: {
                    deny: [/* no patterns */],
                } },
                preview: {
                    allowedHosts: true,
                    'cors': true,
                },
            }
            ''')
        findings = scan_source("vite.config.ts", source)
        self.assertEqual([(finding.rule, finding.line, finding.severity) for finding in findings],
                         [(ALLOWED_HOSTS, 6, "high"), (OPEN_CORS, 7, "high"), (FS_DENY_EMPTY, 3, "high")])
        self.assertIn("preview.allowedHosts", findings[0].message)
        self.assertIn("preview.cors", findings[1].message)
        self.assertIn("replaces the built-in", findings[2].message)

    def test_inherited_settings_are_only_reported_at_their_declarations(self):
        source = dedent('''\
            export default {
                server: { allowedHosts: true, cors: true },
                preview: { port: 4000 },
            };
            ''')
        findings = scan_source("vite.config.js", source)
        self.assertEqual([(finding.rule, finding.line) for finding in findings], [(ALLOWED_HOSTS, 2), (OPEN_CORS, 2)])
        self.assertIn("server.allowedHosts", findings[0].message)
        self.assertIn("server.cors", findings[1].message)

        explicit = "export default { server: { cors: true }, preview: { cors: true } };"
        self.assertEqual([finding.message for finding in scan_source("vite.config.js", explicit)], [
            "Vite server.cors allows CORS requests from any origin.",
            "Vite preview.cors allows CORS requests from any origin.",
        ])

    def test_preview_and_deny_report_only_final_known_literals(self):
        cases = (
            ("preview: { cors: true, cors: false, allowedHosts: true, allowedHosts: ['app.example.test'] }", []),
            ("preview: { cors: true, allowedHosts: true }, preview: {}", []),
            ("preview: { cors: true, allowedHosts: true, ...options }", []),
            ("preview: { cors: true }, ...rest", []),
            ("preview: { allowedHosts: true, ...options, cors: true }", [OPEN_CORS]),
            ("preview: { cors: flag, allowedHosts: Boolean(flag) }", []),
            ("preview: { cors: false, allowedHosts: false }", []),
            ("preview: { cors: 'true', allowedHosts: 'true' }", []),
            ("server: { fs: { deny: [], deny: ['*.example'] } }", []),
            ("server: { fs: { deny: [] }, fs: { deny: ['*.example'] } }", []),
            ("server: { fs: { deny: [], ...options } }", []),
            ("server: { fs: { ...options, deny: [] } }", [FS_DENY_EMPTY]),
            ("server: { fs: { deny: ['*.example'], deny: [] } }", [FS_DENY_EMPTY]),
            ("server: { fs: { deny: ['*.example'] } }", []),
            ("server: { fs: { deny: patterns } }", []),
            ("server: { fs: { deny: [...patterns] } }", []),
            ("server: { fs: { deny: false } }", []),
            ("server: { fs: { deny: '[ ]' } }", []),
        )
        for value, expected in cases:
            with self.subTest(value=value):
                findings = scan_source("vite.config.ts", f"export default {{ {value} }};")
                self.assertEqual([finding.rule for finding in findings], expected)

    def test_unrelated_bindings_and_dynamic_exports_are_ignored(self):
        risk = "{ server: { cors: true } }"
        cases = (
            f"const defineConfig = value => value; export default defineConfig({risk});",
            f"import {{ defineConfig }} from './other'; export default defineConfig({risk});",
            f"import {{ something as defineConfig }} from 'vite'; export default defineConfig({risk});",
            f"import type {{ defineConfig }} from 'vite'; export default defineConfig({risk});",
            f"import {{ type defineConfig }} from 'vite'; export default defineConfig({risk});",
            f"import {{ defineConfig }} from 'vite'; export default defineConfig(() => ({risk}));",
            f"import {{ defineConfig }} from 'vite'; export default defineConfig({risk}).config;",
            f"import {{ defineConfig }} from 'vite'; export default defineConfig({risk}, overrides);",
            f"export default () => ({risk});",
            f"export default {risk}\n.merge(other);",
            f"const demo = {risk}; export default {{}};",
            "export default {server: makeServer({ cors: true })};",
            "export default {server: { cors: Boolean(flag), fs: { strict: !flag } }};",
            f"if (condition)\nmodule.exports = {risk};",
            f"function other(module) {{ module.exports = {risk}; }}",
            f"const module = {{}}; module.exports = {risk};",
            f"module.exports = {risk}; module.exports.server.cors = false;",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(scan_source("vite.config.ts", source), [])

    def test_non_code_cannot_supply_a_default_export(self):
        cases = (
            "const docs = 'export default { server: { cors: true } }';",
            'const docs = `export default { server: { cors: true } }`;',
            'const docs = `${`export default { server: { cors: true } };`}`;',
            "/* export default { server: { cors: true } }; */\nexport default {};",
            "// module.exports = { server: { cors: true } };",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(scan_source("vite.config.js", source), [])

    def test_only_final_known_values_are_reported(self):
        cases = (
            ("{ server: { cors: true }, server: { cors: false } }", []),
            ("{ server: { cors: true }, ...other }", []),
            ("{ server: { allowedHosts: true, cors: true, ...other, cors: true } }", [OPEN_CORS]),
            ("{ server: { cors: true, cors: false, fs: { strict: false, ...other } } }", []),
            ("{ server: { fs: { strict: false }, fs: { strict: true } } }", []),
            ("{ server: { cors: true, [key]: false } }", []),
            ("{ server: { cors: true, get cors() { return false; } } }", []),
            ("{ ...other, server: { cors: false, cors: true, fs: { ...other, strict: false } } }",
             [OPEN_CORS, FS_STRICT]),
        )
        for value, expected in cases:
            with self.subTest(value=value):
                findings = scan_source("vite.config.ts", f"export default {value};")
                self.assertEqual([finding.rule for finding in findings], expected)
