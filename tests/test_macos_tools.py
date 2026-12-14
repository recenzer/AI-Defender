from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from aidefender import macos_setup, tool_files
from aidefender.macos_tools import ASSETS, MAC_NAMES
from scripts.prepare_macos_tools import prepare


class MacToolsTests(unittest.TestCase):
    def test_selects_native_architecture_and_rejects_unreviewed_platforms(self):
        for arch in ("arm64", "x86_64"):
            with self.subTest(arch=arch), patch.object(tool_files.sys, "platform", "darwin"), \
                    patch.object(tool_files.platform, "machine", return_value=arch):
                for key, name in MAC_NAMES.items():
                    tool = tool_files.platform_tool(key)
                    self.assertEqual((tool.filename, tool.sha256), (name, ASSETS[arch, key].binary_sha256 or ''))
                node = tool_files.platform_tool("node")
                self.assertEqual((node.size, node.sha256), tool_files.NATIVE_SITE_NODE["darwin", arch])
                with self.assertRaisesRegex(tool_files.ToolError, "platform"):
                    tool_files.platform_tool("headerfacts")
        with patch.object(tool_files.sys, "platform", "win32"):
            self.assertEqual(tool_files.platform_tool("osv"), tool_files.OSV_FILE)

    def test_respects_known_macos_version_requirements(self):
        with patch.object(tool_files.sys, "platform", "darwin"), \
                patch.object(tool_files.platform, "machine", return_value="arm64"):
            with patch.object(tool_files.platform, "mac_ver", return_value=("12.7.6", (), "arm64")):
                with self.assertRaisesRegex(tool_files.ToolError, "platform"):
                    tool_files.platform_tool("osv")
            with patch.object(tool_files.platform, "mac_ver", return_value=("14.7", (), "arm64")):
                self.assertEqual(tool_files.platform_tool("osv").filename, "osv-scanner")
                with self.assertRaisesRegex(tool_files.ToolError, "platform"):
                    tool_files.platform_tool("hadolint")

    def test_prepare_checks_archive_and_member_before_publishing(self):
        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            downloads = work / "downloads"
            downloads.mkdir()
            archive = downloads / "sample.whl"
            binary = b"stand-in native executable"
            member = "fixture.data/scripts/ruff"
            with ZipFile(archive, "w") as bundle:
                bundle.writestr(member, binary)
                bundle.writestr("../../unexpected", b"do not extract this")
            contents = archive.read_bytes()
            asset = replace(ASSETS["arm64", "ruff"], url="https://example.test/sample.whl",
                            size=len(contents), sha256=sha256(contents).hexdigest(),
                            member=member, binary_size=len(binary), binary_sha256=sha256(binary).hexdigest())
            output = work / "tools"
            with patch.dict(ASSETS, {("arm64", "ruff"): asset}):
                prepare("arm64", ("ruff",), output, downloads)
                self.assertEqual(list(output.iterdir()), [output / "ruff"])
                self.assertEqual((output / "ruff").read_bytes(), binary)
                archive.write_bytes(b"x" * len(contents))
                with self.assertRaisesRegex(ValueError, "checksum"):
                    prepare("arm64", ("ruff",), work / "rejected", downloads)
                self.assertFalse((work / "rejected").exists())

    def test_retained_upstream_archive_proves_binary_integrity(self):
        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            downloads = work / "downloads"
            downloads.mkdir()
            archive = downloads / "sample.whl"
            binary = b"stand-in native executable"
            member = "fixture.data/scripts/ruff"
            with ZipFile(archive, "w") as bundle:
                bundle.writestr(member, binary)
            contents = archive.read_bytes()
            asset = replace(ASSETS["arm64", "ruff"], url="https://example.test/sample.whl",
                            size=len(contents), sha256=sha256(contents).hexdigest(),
                            member=member, binary_size=None, binary_sha256=None)
            output = (work / "tools").resolve()
            with patch.dict(ASSETS, {("arm64", "ruff"): asset}), patch.object(tool_files.sys, "platform", "darwin"), \
                    patch.object(tool_files.platform, "machine", return_value="arm64"), \
                    patch.dict(os.environ, {"AIDEFENDER_TOOLS_DIR": str(output)}), patch("os.access", return_value=True):
                prepare("arm64", ("ruff",), output, downloads)
                self.assertEqual(tool_files.verified_tool("ruff"), output / "ruff")
                (output / "ruff").write_bytes(b"x" * len(binary))
                with self.assertRaisesRegex(tool_files.ToolError, "untrusted"):
                    tool_files.verified_tool("ruff")
                (output / "ruff").write_bytes(binary)
                (output / ".macos-assets/sample.whl").write_bytes(b"x" * len(contents))
                with self.assertRaisesRegex(tool_files.ToolError, "untrusted"):
                    tool_files.verified_tool("ruff")

    def test_managed_setup_only_publishes_all_tools_and_databases_together(self):
        def tools(_arch, keys, output, *, progress):
            for key in keys:
                progress(key)
                folder = output if key in {"ruff", "hadolint"} else output / key
                folder.mkdir(parents=True, exist_ok=True)
                (folder / MAC_NAMES[key]).touch()

        def db(_source, output, ecosystem):
            folder = output / "cache" / "osv-scalibr" / ecosystem
            folder.mkdir(parents=True)
            for name in ("all.zip", "all.json"):
                (folder / name).touch()

        def trivy(binary, _work):
            folder = binary.parent / "cache" / "db"
            folder.mkdir(parents=True)
            for name in ("trivy.db", "metadata.json"):
                (folder / name).touch()

        with TemporaryDirectory() as temporary:
            target = Path(temporary).resolve() / "data" / "managed-tools"
            stages = []
            with patch.object(macos_setup, "macos_managed_tools_dir", return_value=target), \
                    patch.object(macos_setup, "prepare", side_effect=tools) as download, \
                    patch.object(macos_setup, "database", side_effect=db), \
                    patch.object(macos_setup, "_trivy_database", side_effect=OSError("download")) as trivy_step:
                with self.assertRaises(OSError):
                    macos_setup.install(stages.append)
                self.assertFalse(target.exists())
                self.assertEqual(list(target.parent.iterdir()), [])
                trivy_step.side_effect = trivy
                macos_setup.install(stages.append)
                self.assertTrue(macos_setup._complete(target))
                self.assertIn("OSV · Packagist", stages)
                self.assertIn("Trivy · база образов", stages)
                download.reset_mock()
                macos_setup.install(stages.append)
                download.assert_not_called()
