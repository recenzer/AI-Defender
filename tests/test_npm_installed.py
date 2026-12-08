"""Verify installed npm bytes using only locally produced fixture packages."""

import base64
from hashlib import sha256, sha512
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

from aidefender.npm_installed import audit_npm_installed


_NODE = os.environ.get("AIDEFENDER_TEST_NODE")
_NPM = os.environ.get("AIDEFENDER_TEST_NPM_CLI")


class NpmInstalledTests(unittest.TestCase):
    def setUp(self):
        value = TemporaryDirectory(prefix="aidefender-npm-")
        self.addCleanup(value.cleanup)
        self.scratch = Path(value.name)
        self.root = self.scratch / "app"
        self.cache = self.scratch / "cache"
        self.root.mkdir()
        self.cache.mkdir()
        self.packages = {"": {"name": "fixture-app", "version": "1.0.0"}}

    def lock(self):
        (self.root / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": self.packages}),
                                                     encoding="utf-8")

    def sample(self, slot="node_modules/one", name="one", special=None):
        manifest = json.dumps({"name": name, "version": "1.0.0"}).encode()
        members = {"package.json": manifest, "index.js": b"module.exports = 7;\n"}
        raw = BytesIO()
        with tarfile.open(fileobj=raw, mode="w:gz") as archive:
            for path, body in members.items():
                info = tarfile.TarInfo("package/" + path)
                info.size = len(body)
                archive.addfile(info, BytesIO(body))
            if special:
                archive.addfile(special)
        data = raw.getvalue()
        digest = sha512(data).digest()
        token = digest.hex()
        cache = self.cache / "_cacache" / "content-v2" / "sha512" / token[:2] / token[2:4] / token[4:]
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_bytes(data)
        self.packages[slot] = {"name": name, "version": "1.0.0",
                               "integrity": "sha512-" + base64.b64encode(digest).decode()}
        self.lock()
        installed = self.root / slot
        installed.mkdir(parents=True, exist_ok=True)
        for path, body in members.items():
            (installed / path).write_bytes(body)
        return installed, cache

    def test_exact_bytes_and_nested_aliases_and_manifest_unchanged_tampering(self):
        self.sample("node_modules/one")
        nested, _ = self.sample("node_modules/one/node_modules/@scope/alias", "@scope/real")
        clean = audit_npm_installed(self.root, self.cache)
        self.assertEqual((clean["status"], clean["verified_packages"]), ("passed", 2))
        before = (nested / "package.json").read_bytes()
        (nested / "index.js").write_bytes(b"module.exports = 8;\n")
        (nested / "extra.js").write_bytes(b"module.exports = 9;\n")
        report = audit_npm_installed(self.root, self.cache)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["verified_packages"], 1)
        self.assertEqual({row["code"] for row in report["issues"]}, {"modified_package_file", "extra_package_file"})
        self.assertEqual((nested / "package.json").read_bytes(), before)

    def test_missing_and_corrupted_cache_fail_closed(self):
        _, cached = self.sample()
        cached.write_bytes(cached.read_bytes() + b"\x00")
        report = audit_npm_installed(self.root, self.cache)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["issues"][0]["code"], "archive_integrity_mismatch")
        cached.unlink()
        missing = audit_npm_installed(self.root, self.cache)
        self.assertEqual(missing["status"], "incomplete")
        self.assertEqual(missing["issues"][0]["code"], "archive_or_file_unavailable")

    def test_operator_digest_rejects_replaced_lock_even_with_matching_package_bytes(self):
        self.sample()
        lock = self.root / "package-lock.json"
        digest = sha256(lock.read_bytes()).hexdigest()
        self.assertEqual(audit_npm_installed(self.root, self.cache, lock_digest=digest)["status"], "passed")
        lock.write_bytes(lock.read_bytes() + b"\n")
        report = audit_npm_installed(self.root, self.cache, lock_digest=digest)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["issues"][0]["code"], "lock_digest_mismatch")

    def test_archive_links_and_duplicate_paths_do_not_pass(self):
        link = tarfile.TarInfo("package/local-link")
        link.type = tarfile.SYMTYPE
        link.linkname = "index.js"
        self.sample(special=link)
        rejected = audit_npm_installed(self.root, self.cache)
        self.assertEqual(rejected["status"], "incomplete")
        self.assertEqual(rejected["issues"][0]["code"], "unsupported_archive_member")
        self.sample(special=tarfile.TarInfo("package/INDEX.JS"))
        duplicate = audit_npm_installed(self.root, self.cache)
        self.assertEqual(duplicate["issues"][0]["code"], "ambiguous_archive_paths")
        self.sample(special=tarfile.TarInfo("package/../outside-fixture"))
        traversal = audit_npm_installed(self.root, self.cache)
        self.assertEqual(traversal["issues"][0]["code"], "unsupported_archive_path")
        self.assertFalse((self.root / "outside-fixture").exists())

    def test_extra_resolution_file_and_shrinkwrap_are_detected(self):
        installed, _ = self.sample()
        (installed.parent / "one.js").write_bytes(b"module.exports = 'fixture';\n")
        (installed / "index.js").unlink()
        blocked = audit_npm_installed(self.root, self.cache)
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual({row["code"] for row in blocked["issues"]}, {"unexpected_module_entry", "missing_package_file"})
        (self.root / "npm-shrinkwrap.json").write_text("{}", encoding="utf-8")
        report = audit_npm_installed(self.root, self.cache)
        self.assertEqual(report["issues"][0]["code"], "unsupported_shrinkwrap")

    @unittest.skipUnless(_NODE and _NPM and Path(_NODE).is_absolute() and Path(_NPM).is_absolute(),
                         "set AIDEFENDER_TEST_NODE and AIDEFENDER_TEST_NPM_CLI to trusted absolute paths")
    def test_a_real_offline_npm_install_passes_then_detects_changed_source(self):
        package = self.scratch / "local-package"
        package.mkdir()
        local_config, global_config = self.scratch / "user.npmrc", self.scratch / "global.npmrc"
        local_config.touch()
        global_config.touch()
        env = {key: value for key, value in os.environ.items()
               if not key.upper().startswith("NPM_CONFIG_") and key.upper() != "NODE_OPTIONS"}

        def npm(directory, *args):
            result = subprocess.run([_NODE, _NPM, *args, "--ignore-scripts", "--offline", "--no-audit", "--no-fund",
                                     "--bin-links=false", "--cache", str(self.cache), "--userconfig", str(local_config),
                                     "--globalconfig", str(global_config)], cwd=directory, env=env, timeout=30,
                                    capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, "Local fixture npm command failed")

        spec = {"name": "local-fixture", "version": "1.0.0", "main": "index.js"}
        (package / "package.json").write_text(json.dumps(spec), encoding="utf-8")
        (package / "index.js").write_bytes(b"module.exports = 7;\n")
        npm(package, "pack", "--pack-destination", str(self.root))
        project = {"name": "sample-project", "version": "1.0.0",
                   "dependencies": {"local-fixture": "file:local-fixture-1.0.0.tgz"}}
        (self.root / "package.json").write_text(json.dumps(project), encoding="utf-8")
        npm(self.root, "install", "--package-lock-only")
        npm(self.root, "ci")
        command = [sys.executable, "-B", "-m", "aidefender", "npm-installed", str(self.root), "--cache", str(self.cache)]
        good = subprocess.run(command, capture_output=True, check=False, timeout=10)
        self.assertEqual(good.returncode, 0, good.stdout)
        self.assertEqual(json.loads(good.stdout)["verified_packages"], 1)

        evidence = self.scratch / "evidence"
        evidence.mkdir()
        plan = evidence / "plan.json"
        scope = "fixture.npm"
        plan.write_text(json.dumps({"version": 1, "scope": scope, "revision": 17, "checks": [
            {"id": "scan", "kind": "scan", "threshold": "high"},
            {"id": "dependencies", "kind": "npm-installed",
             "lock_sha256": sha256((self.root / "package-lock.json").read_bytes()).hexdigest()},
        ]}), encoding="utf-8")
        key = self.scratch / "fixture-signing.pem"
        private_key = subprocess.run([_NODE, '-e', "process.stdout.write(require('node:crypto')"
                                      ".generateKeyPairSync('ed25519').privateKey.export({type:'pkcs8',format:'pem'}))"],
                                     env=env, capture_output=True, timeout=10, check=True)
        key.write_bytes(private_key.stdout)
        guard = Path(__file__).resolve().parents[1] / "runtime" / "guarded_release.mjs"
        release = [_NODE, str(guard), sys.executable, str(self.root), str(evidence), str(plan), scope, "17", str(key)]
        missing_cache = subprocess.run(release, env=env, capture_output=True, timeout=15, check=False)
        self.assertEqual(missing_cache.returncode, 2)
        self.assertEqual(missing_cache.stdout, b"")
        release.extend(["--npm-cache", str(self.cache)])
        accepted = subprocess.run(release, env=env, capture_output=True, timeout=15, check=False)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertEqual(set(json.loads(accepted.stdout)), {"payload", "signature"})

        installed = self.root / "node_modules" / "local-fixture"
        manifest = (installed / "package.json").read_bytes()
        with (installed / "index.js").open("ab") as stream:
            stream.write(b"// Benign fixture drift\n")
        bad = subprocess.run(command, capture_output=True, check=False, timeout=10)
        self.assertEqual(bad.returncode, 1, bad.stdout)
        self.assertEqual(json.loads(bad.stdout)["issues"], [
            {"status": "mismatch", "code": "modified_package_file", "path": "node_modules/local-fixture/index.js"}])
        self.assertEqual((installed / "package.json").read_bytes(), manifest)
        blocked = subprocess.run(release, env=env, capture_output=True, timeout=15, check=False)
        self.assertEqual(blocked.returncode, 1, blocked.stderr)
        self.assertEqual(blocked.stdout, b"")
        self.assertIn(b"npm_package_bytes_differ", blocked.stderr)
