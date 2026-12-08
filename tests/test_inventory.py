from pathlib import Path
import json
import tempfile
import unittest

from aidefender.inventory import collect


class LockfileInventory(unittest.TestCase):
    def test_reads_selected_formats_without_package_manager(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package-lock.json").write_text(json.dumps({
                "lockfileVersion": 3, "packages": {"": {"version": "0.0.0"},
                "node_modules/@sample/web": {"version": "1.2.0"},
                "node_modules/local": {"link": True},
                "node_modules/web/node_modules/alias": {"name": "actual", "version": "1.0.2"}},
            }), encoding="utf-8")
            (root / "Cargo.lock").write_text('''
version = 4
[[package]]
name = "example"
version = "0.2.1"
source = "registry+https://example.invalid/index"
[[package]]
name = "local"
version = "0.1.0"
''', encoding="utf-8")
            (root / "uv.lock").write_text('''
version = 1
[[package]]
name = "sample"
version = "0.9.9"
source = { registry = "https://example.invalid/simple" }
''', encoding="utf-8")
            (root / "composer.lock").write_text(json.dumps({"packages": [
                {"name": "vendor/demo", "version": "v1.0.0"}],
            }), encoding="utf-8")
            result = collect(root)
            self.assertEqual(len(result["lockfiles"]), 4)
            self.assertEqual(len(result["packages"]), 5)
            self.assertIn({"ecosystem": "npm", "name": "actual", "version": "1.0.2"},
                          result["packages"])
            self.assertEqual(result["unsupported_files"], [])

    def test_refuses_to_guess_from_old_npm_layout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package-lock.json").write_text('{"lockfileVersion":1}', encoding="utf-8")
            result = collect(root)
            self.assertEqual(result["packages"], [])
            self.assertEqual(result["unsupported_files"], ["package-lock.json"])
