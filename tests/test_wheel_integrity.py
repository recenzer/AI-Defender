"""Exercise the offline wheel gate with inert local ZIP fixtures."""

import base64
import csv
import hashlib
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import zipfile


_ROOT = "fixture-1.0.dist-info"
_RECORD = f"{_ROOT}/RECORD"
_MODULE = "fixture/module.py"
_PAYLOAD = b"VALUE = 1\n"


def _record_row(name, data):
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
    return name, f"sha256={digest.decode('ascii')}", str(len(data))


class WheelIntegrityTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix="aidefender-wheel-")
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "fixture-1.0-py3-none-any.whl"

    def fixture(self, *, files=None, record=None, extra=(), rewrite=None):
        contents = {
            f"{_ROOT}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            f"{_ROOT}/METADATA": b"Metadata-Version: 2.1\nName: fixture\nVersion: 1.0\n",
            _MODULE: _PAYLOAD,
        }
        if rewrite is not None:
            rewrite(contents)
        rows = {name: _record_row(name, data) for name, data in contents.items()}
        if files is not None:
            files(contents)
        if record is not None:
            record(rows)
        manifest = StringIO(newline="")
        writer = csv.writer(manifest)
        writer.writerows(rows.values())
        writer.writerow((_RECORD, "", ""))
        with zipfile.ZipFile(self.path, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name in extra:
                archive.writestr(name, b"")
            for name, data in contents.items():
                archive.writestr(name, data)
            archive.writestr(_RECORD, manifest.getvalue().encode("utf-8"))
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    def command(self, *args, status, code=None, path=None, verified=3):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "aidefender", "wheel-integrity", *map(str, args)],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, {"passed": 0, "blocked": 1, "incomplete": 2}[status], result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], status, report)
        if code:
            issue = {"status": "mismatch" if status == "blocked" else "incomplete", "code": code}
            if path is not None:
                issue["path"] = path
            self.assertEqual(report["issues"], [issue])
        else:
            self.assertEqual(report["issues"], [])
            self.assertEqual(report["verified_files"], verified)

    def test_digest_mismatch_and_missing_inputs(self):
        pin = self.fixture()
        self.command(self.path, "--sha256", pin.upper(), status="passed")
        self.command(self.path, "--sha256", "0" * 64, status="blocked", code="wheel_digest_mismatch")
        self.command(self.path, status="incomplete", code="missing_or_invalid_wheel_digest")
        self.command(self.path, "--sha256", "not-a-sha256", status="incomplete", code="missing_or_invalid_wheel_digest")
        self.command("--sha256", pin, status="incomplete", code="expected_wheel_file")
        self.path.unlink()
        self.command(self.path, "--sha256", pin, status="incomplete", code="wheel_unavailable")

    def test_record_mismatches_with_and_without_trusted_pin(self):
        cases = [
            ("wheel_record_hash_mismatch", lambda files: files.update({_MODULE: b"VALUE = 2\n"}), None),
            ("wheel_record_size_mismatch", None, lambda rows: rows.update({
                _MODULE: (*rows[_MODULE][:2], str(len(_PAYLOAD) + 1)),
            })),
            ("wheel_record_unlisted_file", None, lambda rows: rows.pop(_MODULE)),
            ("wheel_record_missing_file", lambda files: files.pop(_MODULE), None),
        ]
        for code, files, record in cases:
            with self.subTest(code=code):
                pin = self.fixture(files=files, record=record)
                self.command(self.path, "--sha256", pin, status="blocked", code=code, path=_MODULE)
                self.command(self.path, status="incomplete", code="missing_or_invalid_wheel_digest")
                corrected = self.fixture()
                self.command(self.path, "--sha256", corrected, status="passed")

    def test_missing_manifest_evidence_cannot_pass(self):
        pin = self.fixture(record=lambda rows: rows.update({_MODULE: (_MODULE, "", str(len(_PAYLOAD)))}))
        self.command(self.path, "--sha256", pin, status="incomplete", code="unsupported_wheel_record_hash")
        pin = self.fixture(record=lambda rows: rows.update({_MODULE: (*rows[_MODULE][:2], "")}))
        self.command(self.path, "--sha256", pin, status="incomplete", code="missing_or_invalid_wheel_record_size")

    def test_explicit_directories_and_ambiguous_names(self):
        pin = self.fixture(extra=["fixture/"])
        self.command(self.path, "--sha256", pin, status="passed")
        pin = self.fixture(extra=["Fixture/"])
        self.command(self.path, "--sha256", pin, status="incomplete", code="ambiguous_wheel_paths")

    def test_pinned_wheel_layout_and_identity(self):
        metadata = f"{_ROOT}/METADATA"
        wheel = f"{_ROOT}/WHEEL"
        wrong_name = b"Metadata-Version: 2.1\nName: other\nVersion: 1.0\n"
        cases = (
            ("wheel_filename_identity_mismatch", _ROOT, "other-1.0-py3-none-any.whl", None),
            ("wheel_metadata_identity_mismatch", metadata, None, lambda files: files.update({metadata: wrong_name})),
            ("wheel_filename_tag_mismatch", wheel, "fixture-1.0-py2.py3-none-any.whl", None),
            ("wheel_filename_build_mismatch", wheel, "fixture-1.0-2-py3-none-any.whl",
             lambda files: files.update({wheel: files[wheel] + b"Build: 1\n"})),
            ("wheel_invalid_data_install_scheme", "fixture-1.0.data/mystery/config.txt", None,
             lambda files: files.update({"fixture-1.0.data/mystery/config.txt": b"data\n"})),
            ("wheel_install_destination_collision", "fixture-1.0.data/purelib/fixture/module.py", None,
             lambda files: files.update({"fixture-1.0.data/purelib/fixture/module.py": b"other data\n"})),
        )
        original = self.path
        for code, path, filename, rewrite in cases:
            with self.subTest(code=code):
                if filename is not None:
                    self.path = original.with_name(filename)
                pin = self.fixture(rewrite=rewrite)
                self.command(self.path, "--sha256", pin, status="blocked", code=code, path=path)
                self.command(self.path, status="incomplete", code="missing_or_invalid_wheel_digest")
                self.path = original
                corrected = self.fixture()
                self.command(self.path, "--sha256", corrected, status="passed")

    def test_compatible_tags_build_data_and_archive_renames(self):
        wheel = f"{_ROOT}/WHEEL"
        original = self.path
        self.path = original.with_name("fixture-1.0.0-2-py2.py3-none-any.whl")
        pin = self.fixture(rewrite=lambda files: files.update({
            wheel: files[wheel] + b"Tag: py2-none-any\nBuild: 2\n",
            "fixture-1.0.data/purelib/fixture/other.py": b"VALUE = 2\n",
            "fixture-1.0.data/scripts/module.py": b"VALUE = 3\n",
        }))
        self.command(self.path, "--sha256", pin, status="passed", verified=5)
        renamed = original.with_name("stored-copy.whl")
        self.path.rename(renamed)
        self.command(renamed, "--sha256", pin, status="passed", verified=5)


if __name__ == "__main__":
    unittest.main()
