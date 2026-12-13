from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest

from aidefender.scan import scan_project
from aidefender.source import scan_source


IMAGE_LOCAL_IP = "SRC.NEXT.IMAGE_LOCAL_IP_ENABLED"


class NextConfigTests(unittest.TestCase):
    def test_project_scan_reports_the_exact_option_line(self):
        source = dedent('''\
            /** @type {import('next').NextConfig} */
            module.exports = {
                images: {
                    'dangerouslyAllowLocalIP':
                        true,
                },
            };
            ''')
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = root / "app"
            app.mkdir()
            (app / "next.config.js").write_text(source, encoding="utf-8")
            (app / "other.config.js").write_text(source, encoding="utf-8")
            finding, = scan_project(root).findings
            self.assertEqual((finding.rule, finding.severity, finding.path, finding.line),
                             (IMAGE_LOCAL_IP, "high", "app/next.config.js", 4))

    def test_default_exports_for_js_mjs_and_ts(self):
        literal = "export default { images: { dangerouslyAllowLocalIP: true } }"
        cases = (
            ("next.config.js", literal),
            (r"app\next.config.mjs", literal),
            ("next.config.ts", "import type { NextConfig } from 'next';\n" + literal + " satisfies NextConfig"),
        )
        for path, source in cases:
            with self.subTest(path=path):
                self.assertEqual([finding.rule for finding in scan_source(path, source)], [IMAGE_LOCAL_IP])

    def test_ignores_noncanonical_files(self):
        literal = "export default { images: { dangerouslyAllowLocalIP: true } }"
        for path in ("app.ts", "vite.config.ts", "next.config.cjs", "next.config.cts", "next.config.mts",
                     "next.config.ts.example", "backup.next.config.js"):
            with self.subTest(path=path):
                self.assertEqual(scan_source(path, literal), [])

    def test_only_final_known_image_options_are_reported(self):
        cases = (
            ("{ images: { dangerouslyAllowLocalIP: true, dangerouslyAllowLocalIP: false } }", []),
            ("{ images: { dangerouslyAllowLocalIP: true }, images: {} }", []),
            ("{ images: { dangerouslyAllowLocalIP: true, ...options } }", []),
            ("{ images: { dangerouslyAllowLocalIP: true }, ...rest }", []),
            ("{ images: { dangerouslyAllowLocalIP: true, [key]: false } }", []),
            ("{ images: { dangerouslyAllowLocalIP: true, get dangerouslyAllowLocalIP() { return false; } } }", []),
            ("{ ...rest, images: { dangerouslyAllowLocalIP: false, ...options, dangerouslyAllowLocalIP: true } }",
             [IMAGE_LOCAL_IP]),
        )
        for value, expected in cases:
            with self.subTest(value=value):
                findings = scan_source("next.config.ts", f"export default {value};")
                self.assertEqual([finding.rule for finding in findings], expected)

    def test_skips_fixed_and_dynamic_values(self):
        cases = (
            "export default { images: { dangerouslyAllowLocalIP: false } };",
            "export default { images: {} };",
            "export default { images: { dangerouslyAllowLocalIP: 'true' } };",
            "export default { images: { dangerouslyAllowLocalIP: Boolean(env) } };",
            "export default { images: createOptions({ dangerouslyAllowLocalIP: true }) };",
            "export default { plugin: { images: { dangerouslyAllowLocalIP: true } } };",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(scan_source("next.config.js", source), [])

    def test_ignores_unexported_objects_comments_and_wrappers(self):
        literal = "{ images: { dangerouslyAllowLocalIP: true } }"
        cases = (
            f"const sample = {literal}; export default {{}};",
            f"export const config = {literal};",
            f"export default () => ({literal});",
            f"export default wrap({literal});",
            f"import {{ defineConfig as config }} from 'vite'; export default config({literal});",
            f"export default {literal}.other;",
            f"// export default {literal};",
            f"/* module.exports = {literal}; */ export default {{}};",
            f"const example = 'export default {literal};';",
            f"const example = `${{`export default {literal};`}}`;",
            f"const module = {{}}; module.exports = {literal};",
            f"function update(module) {{ module.exports = {literal}; }}",
            f"if (condition)\nmodule.exports = {literal};",
            f"module.exports = {literal}; module.exports.images.dangerouslyAllowLocalIP = false;",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(scan_source("next.config.js", source), [])
