"""Verify npm-installed release outcomes with offline package fixtures."""

import base64
from hashlib import sha256, sha512
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest


_SLOT = "node_modules/one"
_SOURCE = b"module.exports = 7;\n"


class NpmReleaseCliTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix="aidefender-npm-release-")
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.root = self.scratch / "app"
        self.cache = self.scratch / "cache"
        self.package = self.root / _SLOT
        self.package.mkdir(parents=True)
        self.source = self.package / "index.js"
        self.lock = self.root / "package-lock.json"

        manifest = {"name": "one", "version": "1.0.0"}
        members = {"package.json": json.dumps(manifest).encode("utf-8"), "index.js": _SOURCE}
        output = BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            for name, data in members.items():
                (self.package / name).write_bytes(data)
                info = tarfile.TarInfo(f"package/{name}")
                info.size = len(data)
                archive.addfile(info, BytesIO(data))

        raw = output.getvalue()
        digest = sha512(raw).digest()
        token = digest.hex()
        self.blob = self.cache / "_cacache" / "content-v2" / "sha512" / token[:2] / token[2:4] / token[4:]
        self.blob.parent.mkdir(parents=True)
        self.blob.write_bytes(raw)
        integrity = "sha512-" + base64.b64encode(digest).decode("ascii")
        lock_data = {"lockfileVersion": 3, "packages": {"": {}, _SLOT: {**manifest, "integrity": integrity}}}
        self.lock_bytes = json.dumps(lock_data).encode("utf-8")
        self.lock.write_bytes(self.lock_bytes)
        self.lock_pin = sha256(self.lock_bytes).hexdigest()

    def assert_cli(self, status, code=None, path=None):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "aidefender", "npm-installed", str(self.root),
             "--cache", str(self.cache), "--lock-sha256", self.lock_pin],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, {"passed": 0, "blocked": 1, "incomplete": 2}[status],
                         (result.stdout, result.stderr))
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], status, report)
        issues = []
        if code is not None:
            issue = {"status": "mismatch" if status == "blocked" else "incomplete", "code": code}
            if path is not None:
                issue["path"] = path
            issues.append(issue)
        self.assertEqual(report["issues"], issues)
        if status == "passed":
            self.assertEqual(report["verified_packages"], 1)

    def assert_missing_evidence(self, file, code, path=None):
        moved = self.scratch / "withheld"
        file.rename(moved)
        try:
            self.assert_cli("incomplete", code, path)
        finally:
            moved.rename(file)

    def test_lock_digest_mismatch(self):
        self.lock.write_bytes(self.lock_bytes + b"\n")
        self.assert_cli("blocked", "lock_digest_mismatch")
        self.assert_missing_evidence(self.lock, "installed_tree_or_inputs_unavailable")
        self.lock.write_bytes(self.lock_bytes)
        self.assert_cli("passed")

    def test_unexpected_module_entry(self):
        stray = self.package.parent / "one.js"
        stray.write_bytes(_SOURCE)
        self.assert_cli("blocked", "unexpected_module_entry")
        self.assert_missing_evidence(self.lock, "installed_tree_or_inputs_unavailable")
        stray.unlink()
        self.assert_cli("passed")

    def test_unexpected_package(self):
        extra = self.package.parent / "two"
        extra.mkdir()
        (extra / "package.json").write_text('{"name":"two","version":"1.0.0"}', encoding="utf-8")
        self.assert_cli("blocked", "unexpected_package", "node_modules/two")
        self.assert_missing_evidence(self.lock, "installed_tree_or_inputs_unavailable")
        extra.rename(self.scratch / "two")
        self.assert_cli("passed")

    def test_missing_package(self):
        moved = self.scratch / "one"
        self.package.rename(moved)
        self.assert_cli("blocked", "missing_package", _SLOT)
        self.assert_missing_evidence(self.lock, "installed_tree_or_inputs_unavailable")
        moved.rename(self.package)
        self.assert_cli("passed")

    def test_extra_package_file(self):
        extra = self.package / "extra.js"
        extra.write_bytes(_SOURCE)
        self.assert_cli("blocked", "extra_package_file", f"{_SLOT}/extra.js")
        self.assert_missing_evidence(self.blob, "archive_or_file_unavailable", _SLOT)
        extra.unlink()
        self.assert_cli("passed")

    def test_modified_package_file(self):
        self.source.write_bytes(b"module.exports = 8;\n")
        self.assert_cli("blocked", "modified_package_file", f"{_SLOT}/index.js")
        self.assert_missing_evidence(self.blob, "archive_or_file_unavailable", _SLOT)
        self.source.write_bytes(_SOURCE)
        self.assert_cli("passed")

    def test_missing_package_file(self):
        self.source.unlink()
        self.assert_cli("blocked", "missing_package_file", f"{_SLOT}/index.js")
        self.assert_missing_evidence(self.blob, "archive_or_file_unavailable", _SLOT)
        self.source.write_bytes(_SOURCE)
        self.assert_cli("passed")

    def test_package_file_replaced_by_directory(self):
        self.source.unlink()
        self.source.mkdir()
        (self.source / "index.js").write_bytes(_SOURCE)
        self.assert_cli("blocked", "package_file_replaced_by_directory", f"{_SLOT}/index.js")
        self.assert_missing_evidence(self.blob, "archive_or_file_unavailable", _SLOT)
        self.source.rename(self.scratch / "directory")
        self.source.write_bytes(_SOURCE)
        self.assert_cli("passed")
