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
                "node_modules/@node_modules/example": {"version": "1.2.0"},
                "node_modules/local": {"link": True},
                "node_modules/web/node_modules/alias": {"name": "actual", "version": "1.0.2"}},
            }), encoding="utf-8")
            (root / "Cargo.lock").write_text('''
version = 4
[[package]]
name = "example"
version = "0.2.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "local"
version = "0.1.0"
''', encoding="utf-8")
            (root / "uv.lock").write_text('''
version = 1
[[package]]
name = "sample"
version = "0.9.9"
source = { registry = "https://pypi.org/simple" }
''', encoding="utf-8")
            (root / "composer.lock").write_text(json.dumps({"packages": [
                {"name": "vendor/demo", "version": "v1.0.0"}],
            }), encoding="utf-8")
            result = collect(root)
            self.assertEqual(len(result["lockfiles"]), 4)
            self.assertEqual(len(result["packages"]), 6)
            self.assertIn({"ecosystem": "npm", "name": "@node_modules/example", "version": "1.2.0"},
                          result["packages"])
            self.assertIn({"ecosystem": "npm", "name": "actual", "version": "1.0.2"},
                          result["packages"])
            self.assertEqual(result["unsupported_files"], [])
            self.assertEqual(result["omitted_packages"], 1)

    def test_refuses_to_guess_from_old_npm_layout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package-lock.json").write_text('{"lockfileVersion":1}', encoding="utf-8")
            result = collect(root)
            self.assertEqual(result["packages"], [])
            self.assertEqual(result["unsupported_files"], ["package-lock.json"])

    def test_reads_standalone_legacy_shrinkwrap(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "npm-shrinkwrap.json").write_text(json.dumps({
                "lockfileVersion": 2, "packages": {"node_modules/fixture": {"version": "1.0.0"}},
            }), encoding="utf-8")
            result = collect(root)
            self.assertEqual(result["lockfiles"], ["npm-shrinkwrap.json"])
            self.assertEqual(result["packages"], [{"ecosystem": "npm", "name": "fixture", "version": "1.0.0"}])
            self.assertEqual(result["omitted_packages"], 0)

            (root / "npm-shrinkwrap.json").write_text('{"lockfileVersion":1}', encoding="utf-8")
            result = collect(root)
            self.assertEqual(result["lockfiles"], [])
            self.assertEqual(result["packages"], [])
            self.assertEqual(result["unsupported_files"], ["npm-shrinkwrap.json"])

    def test_two_npm_lockfiles_have_no_unambiguous_precedence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package-lock.json").write_text(json.dumps({
                "lockfileVersion": 3, "packages": {"node_modules/fixture": {"version": "2.0.0"}},
            }), encoding="utf-8")
            for shrinkwrap in ('{"lockfileVersion":1}', json.dumps({
                "lockfileVersion": 3, "packages": {"node_modules/fixture": {"version": "1.0.0"}},
            })):
                with self.subTest(shrinkwrap=shrinkwrap):
                    (root / "npm-shrinkwrap.json").write_text(shrinkwrap, encoding="utf-8")
                    result = collect(root)
                    self.assertEqual(result["lockfiles"], [])
                    self.assertEqual(result["packages"], [])
                    self.assertEqual(result["unsupported_files"], ["npm-shrinkwrap.json", "package-lock.json"])

    def test_duplicate_json_keys_are_rejected(self):
        cases = {
            "package-lock.json": '{"lockfileVersion":3,"packages":{"node_modules/fixture":'
                                 '{"version":"1.0.0","version":"2.0.0"}}}',
            "npm-shrinkwrap.json": '{"lockfileVersion":3,"packages":{"node_modules/fixture":{"version":"1.0.0"}},'
                                   '"packages":{"node_modules/fixture":{"version":"2.0.0"}}}',
            "composer.lock": '{"packages":[{"name":"vendor/fixture","version":"1.0.0","version":"2.0.0"}]}',
        }
        for filename, content in cases.items():
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / filename).write_text(content, encoding="utf-8")
                result = collect(root)
                self.assertEqual(result["packages"], [])
                self.assertEqual(result["unsupported_files"], [filename])

    def test_npm_workspace_and_nonregistry_sources_are_omissions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
                "": {"version": "1.0.0", "workspaces": ["packages/*"]},
                "packages/local": {"name": "fixture-local", "version": "1.0.0"},
                "node_modules/fixture-local": {"link": True, "resolved": "packages/local"},
                "node_modules/fixture-git": {"version": "1.0.0", "resolved": "git+https://example.invalid/fixture"},
                "node_modules/fixture-url": {"version": "1.0.0",
                                             "resolved": "https://npm.example.invalid/fixture-url/-/fixture-url-1.0.0.tgz"},
                "node_modules/fixture-file": {"version": "1.0.0", "resolved": "file:fixture.tgz"},
                "node_modules/fixture-bundled": {"version": "1.0.0", "inBundle": True},
                "node_modules/alias": {"name": "@fixture/registry", "version": "1.0.0",
                                       "resolved": "https://registry.npmjs.org/@fixture/registry/-/registry-1.0.0.tgz"},
                "node_modules/fixture-without-resolution": {"version": "2.0.0"},
            }}), encoding="utf-8")
            result = collect(root)
            self.assertEqual([item["name"] for item in result["packages"]], [
                "@fixture/registry", "fixture-without-resolution",
            ])
            self.assertEqual(result["omitted_packages"], 5)
            self.assertEqual(result["unsupported_files"], [])

    def test_cargo_git_and_alternate_registry_are_omissions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Cargo.lock").write_text('''
version = 4
[[package]]
name = "local"
version = "1.0.0"
[[package]]
name = "git-fixture"
version = "1.0.0"
source = "git+https://example.invalid/fixture"
[[package]]
name = "alternate"
version = "1.0.0"
source = "registry+https://example.invalid/index"
[[package]]
name = "registry-fixture"
version = "1.0.0"
source = "sparse+https://index.crates.io/"
''', encoding="utf-8")
            result = collect(root)
            self.assertEqual([item["name"] for item in result["packages"]], ["registry-fixture"])
            self.assertEqual(result["omitted_packages"], 2)

    def test_uv_counts_nonregistry_sources_but_skips_the_local_project_root(self):
        for root_source in ("editable", "virtual"):
            with self.subTest(root_source=root_source), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / "uv.lock").write_text(f'''
version = 1
[[package]]
name = "local"
version = "1.0.0"
source = {{ {root_source} = "." }}
[[package]]
name = "url-fixture"
version = "1.0.0"
source = {{ url = "https://example.invalid/fixture.whl" }}
[[package]]
name = "alternate"
version = "1.0.0"
source = {{ registry = "https://example.invalid/simple" }}
[[package]]
name = "editable-fixture"
version = "1.0.0"
source = {{ editable = "../fixture" }}
[[package]]
name = "registry-fixture"
version = "1.0.0"
source = {{ registry = "https://pypi.org/simple/" }}
''', encoding="utf-8")
                result = collect(root)
                self.assertEqual([item["name"] for item in result["packages"]], ["registry-fixture"])
                self.assertEqual(result["omitted_packages"], 3)

    def test_composer_local_dist_is_an_omission_without_losing_standard_dist_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "composer.lock").write_text(json.dumps({"packages": [
                {"name": "vendor/normal", "version": "v1.0.0",
                 "source": {"type": "git", "url": "https://example.invalid/source"},
                 "dist": {"type": "zip", "url": "https://example.invalid/archive.zip"}},
                {"name": "vendor/path", "version": "v1.0.0", "dist": {"type": "path", "url": "./packages/path"}},
                {"name": "vendor/archive", "version": "v1.0.0", "dist": {"type": "zip", "url": "./packages/archive.zip"}},
            ]}), encoding="utf-8")
            result = collect(root)
            self.assertEqual([item["name"] for item in result["packages"]], ["vendor/normal"])
            self.assertEqual(result["omitted_packages"], 2)
