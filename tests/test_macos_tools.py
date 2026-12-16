from dataclasses import replace
from datetime import datetime, timezone
from errno import EACCES, EIO
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import os
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from aidefender import analyzer_setup, image_audit, tool_files
from aidefender.analyzer_assets import analyzer_path, assets_for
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

    def test_windows_and_linux_managed_cache_preserves_bundled_website_tools(self):
        for system, arch, variable, install_name in (
            ("win32", "AMD64", "LOCALAPPDATA", "Program Files"),
            ("linux", "x86_64", "XDG_DATA_HOME", "AppImage"),
        ):
            with self.subTest(system=system), TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                data = root / "data"
                bundled = root / install_name / "tools"
                (bundled / "site").mkdir(parents=True)
                executable = bundled.parent / ("AI-Defender.exe" if system == "win32" else "AI-Defender")
                with (
                    patch.object(tool_files.sys, "platform", system),
                    patch.object(tool_files.sys, "frozen", True, create=True),
                    patch.object(tool_files.sys, "executable", str(executable)),
                    patch.object(tool_files.platform, "machine", return_value=arch),
                    patch.dict(os.environ, {variable: str(data)}, clear=True),
                ):
                    self.assertTrue(analyzer_setup.enabled())
                    self.assertEqual(tool_files.tools_dir(), bundled)
                    managed = tool_files.managed_tools_dir()
                    self.assertTrue(managed.is_relative_to(data))
                    for key in assets_for(system, arch):
                        target = analyzer_path(managed, key, system)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.touch()
                    self.assertEqual(tool_files.tools_dir(), managed)
                    with patch.object(tool_files, "_verified_path", side_effect=lambda path, *_: path):
                        self.assertEqual(tool_files.verified_tool("node").parent, bundled / "site")
                        self.assertEqual(tool_files.verified_tool("ruff").parent, managed)

    def test_selects_analyzers_for_project_inputs_and_server_roles(self):
        with TemporaryDirectory() as temporary:
            project = Path(temporary).resolve()
            (project / "README.md").touch()
            self.assertEqual(analyzer_setup.project_selection(project), analyzer_setup.Selection())
            for name in ("app.py", "package-lock.json", "different.tar"):
                (project / name).touch()
            (project / "node_modules").mkdir()
            (project / "node_modules" / "Cargo.lock").touch()
            workflows = project / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").touch()
            selected = analyzer_setup.project_selection(project)
            self.assertEqual(selected.tools, ("osv", "ruff", "zizmor"))
            self.assertEqual(selected.ecosystems, ("npm",))
        self.assertEqual(analyzer_setup.server_selection().tools, ("osv",))
        self.assertEqual(analyzer_setup.server_selection().ecosystems, ("Alpine", "Debian", "Ubuntu"))

    def test_repairs_selected_components_without_losing_existing_analyzers(self):
        with TemporaryDirectory() as temporary:
            target = Path(temporary).resolve() / "data" / "managed-tools"
            target.mkdir(parents=True)
            binary = analyzer_path(target, "osv", analyzer_setup.sys.platform)
            binary.parent.mkdir()
            binary.write_bytes(b"corrupt")
            ruff = analyzer_path(target, "ruff", analyzer_setup.sys.platform)
            ruff.write_bytes(b"good")
            old = target / "osv" / "cache" / "osv-scalibr" / "PyPI" / "all.zip"
            old.parent.mkdir(parents=True)
            old.write_bytes(b"keep")

            def tools(system, keys, output, *, progress):
                self.assertEqual(tuple(keys), ("osv",))
                progress("osv")
                exe = analyzer_path(output, "osv", system)
                exe.parent.mkdir(parents=True)
                exe.write_bytes(b"replacement")

            def db(_source, output, ecosystem):
                self.assertEqual(ecosystem, "npm")
                folder = output / "cache" / "osv-scalibr" / ecosystem
                folder.mkdir(parents=True)
                (folder / "all.zip").write_bytes(b"new")

            selection = analyzer_setup.Selection(("osv",), ("npm",))
            with (
                patch.object(analyzer_setup, "managed_tools_dir", return_value=target),
                patch.object(analyzer_setup, "current_assets", return_value=assets_for("win32", "AMD64")),
                patch.object(analyzer_setup, "platform_tool"),
                patch.object(analyzer_setup, "verified_tool", side_effect=tool_files.ToolError("untrusted")),
                patch.object(analyzer_setup, "osv_database", return_value=None),
                patch.object(analyzer_setup, "prepare_tools", side_effect=tools),
                patch.object(analyzer_setup, "database", side_effect=OSError("download")) as database,
                patch.object(analyzer_setup, "_database", return_value=("2026-12-01", True)),
            ):
                setup = analyzer_setup.plan(selection)
                self.assertEqual(setup.tools, ("osv",))
                self.assertEqual(setup.ecosystems, ("npm",))
                with self.assertRaises(OSError):
                    analyzer_setup.install(setup, lambda _: None)
                self.assertEqual(binary.read_bytes(), b"corrupt")
                database.side_effect = db
                analyzer_setup.install(setup, lambda _: None)
                self.assertEqual(binary.read_bytes(), b"replacement")
                self.assertEqual(ruff.read_bytes(), b"good")
                self.assertEqual(old.read_bytes(), b"keep")
                self.assertFalse(list(target.parent.glob(".download-*")))
                self.assertFalse(list(target.parent.glob(".recovery-*")))

    def test_repair_replaces_regular_file_blocking_the_managed_osv_directory(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            target = root / "managed-tools"
            target.mkdir()
            blocker = target / "osv"
            blocker.write_bytes(b"damaged managed file")
            external = root / "external"
            external.mkdir()
            outside = external / "all.zip"
            outside.write_bytes(b"external database")
            setup = analyzer_setup.SetupPlan(("osv",), (), False, 0, 0, 0)

            def prepare(system, _keys, output, *, progress):
                binary = analyzer_path(output, "osv", system)
                binary.parent.mkdir(parents=True)
                binary.write_bytes(b"prepared analyzer")

            rename = Path.rename

            def unavailable_stage(source, dest):
                if dest == blocker and source.parent.name == "tools":
                    raise OSError(EIO, "simulated publish failure")
                return rename(source, dest)

            with (
                patch.object(analyzer_setup, "managed_tools_dir", return_value=target),
                patch.object(analyzer_setup, "current_assets", return_value=assets_for("win32", "AMD64")),
                patch.object(analyzer_setup, "prepare_tools", side_effect=prepare),
                patch.dict(os.environ, {"AIDEFENDER_OSV_CACHE": str(external)}),
            ):
                with patch.object(Path, "rename", new=unavailable_stage):
                    with self.assertRaises(OSError):
                        analyzer_setup.install(setup, lambda _: None)
                self.assertEqual(blocker.read_bytes(), b"damaged managed file")
                analyzer_setup.install(setup, lambda _: None)
                binary = analyzer_path(target, "osv", analyzer_setup.sys.platform)
                self.assertEqual(binary.read_bytes(), b"prepared analyzer")
                self.assertEqual(outside.read_bytes(), b"external database")

    def test_trivy_plan_repairs_truncated_database_even_with_fresh_metadata(self):
        page_size = 4096

        def page(number):
            meta = pack("<IIII5Q", 0xED0CDAED, 2, page_size, 0, 3, 0, 2, 4, number)
            digest = 0xCBF29CE484222325
            for value in meta:
                digest = ((digest ^ value) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
            return (pack("<QHHI", number, 4, 0, 0) + meta + pack("<Q", digest)).ljust(page_size, b"\0")

        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            binary = analyzer_path(root, "trivy", analyzer_setup.sys.platform)
            cache = binary.parent / "cache" / "db"
            cache.mkdir(parents=True)
            now = datetime.now(timezone.utc)
            (cache / "metadata.json").write_text(json.dumps({"Version": 2, "UpdatedAt": now.isoformat()}),
                                                  encoding="utf-8")
            database = cache / "trivy.db"
            with (
                patch.object(analyzer_setup, "current_assets", return_value=assets_for("win32", "AMD64")),
                patch.object(analyzer_setup, "platform_tool"),
                patch.object(analyzer_setup, "verified_tool", return_value=binary),
                patch.object(image_audit, "analyzer_roots", return_value=(root,)),
            ):
                selection = analyzer_setup.Selection(("trivy",))
                database.write_bytes(page(0) + page(1) + b"\0" * (2 * page_size))
                self.assertFalse(analyzer_setup.plan(selection).actionable)
                # bbolt recovers using its second metadata page when the first is unreadable.
                database.write_bytes(b"\0" * page_size + page(1) + b"\0" * (2 * page_size))
                self.assertFalse(analyzer_setup.plan(selection).actionable)
                database.write_bytes(page(0) + page(1))
                repair = analyzer_setup.plan(selection)
                self.assertTrue(repair.trivy_database)
                self.assertFalse(repair.tools)

    def test_publish_keeps_recovery_files_when_rollback_is_denied(self):
        for rollback_denied in (False, True):
            with self.subTest(rollback_denied=rollback_denied), TemporaryDirectory() as temporary:
                target = Path(temporary).resolve() / "data" / "managed-tools"
                setup = analyzer_setup.SetupPlan(("osv", "ruff"), (), False, 0, 0, 0)
                installed = {key: analyzer_path(target, key, analyzer_setup.sys.platform) for key in setup.tools}
                for key, path in installed.items():
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(f"original {key}".encode())

                def prepare_tools(system, keys, output, *, progress):
                    for key in keys:
                        binary = analyzer_path(output, key, system)
                        binary.parent.mkdir(parents=True, exist_ok=True)
                        binary.write_bytes(f"replacement {key}".encode())

                rename = Path.rename

                def fail_rename(source, dest):
                    if dest == installed["ruff"]:
                        if any(part.startswith(".download-") for part in source.parts):
                            raise OSError(EIO, "simulated publish failure")
                        if rollback_denied and source.parent.name.startswith(".recovery-"):
                            raise PermissionError(EACCES, "simulated rollback access denial")
                    return rename(source, dest)

                with (
                    patch.object(analyzer_setup, "managed_tools_dir", return_value=target),
                    patch.object(analyzer_setup, "current_assets", return_value=assets_for("win32", "AMD64")),
                    patch.object(analyzer_setup, "prepare_tools", side_effect=prepare_tools),
                    patch.object(Path, "rename", new=fail_rename),
                ):
                    if rollback_denied:
                        with self.assertLogs("aidefender.analyzer_setup", level="ERROR") as messages:
                            with self.assertRaisesRegex(tool_files.ToolError, "^setup_rollback_failed$"):
                                analyzer_setup.install(setup, lambda _: None)
                    else:
                        with self.assertRaises(OSError) as caught:
                            analyzer_setup.install(setup, lambda _: None)
                        self.assertEqual(caught.exception.errno, EIO)
                self.assertEqual(installed["osv"].read_bytes(), b"original osv")
                self.assertFalse(list(target.parent.glob(".download-*")))
                recoveries = list(target.parent.glob(".recovery-*"))
                if rollback_denied:
                    self.assertFalse(installed["ruff"].exists())
                    self.assertEqual(len(recoveries), 1)
                    self.assertIn(recoveries[0].name, messages.output[0])
                    rescued = recoveries[0] / installed["ruff"].relative_to(target)
                    self.assertEqual(rescued.read_bytes(), b"original ruff")
                else:
                    self.assertEqual(installed["ruff"].read_bytes(), b"original ruff")
                    self.assertEqual(recoveries, [])

    def test_refresh_reuses_verified_binary_and_estimates_previous_database_size(self):
        with TemporaryDirectory() as temporary:
            cache = Path(temporary).resolve()
            archive = cache / "osv-scalibr" / "npm" / "all.zip"
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b"existing database")
            with (
                patch.object(analyzer_setup, "current_assets", return_value=assets_for("win32", "AMD64")),
                patch.object(analyzer_setup, "platform_tool"),
                patch.object(analyzer_setup, "verified_tool", return_value=cache / "osv-scanner.exe"),
                patch.object(analyzer_setup, "osv_database", return_value=(cache, "2026-12-16", True)),
                patch.dict(os.environ, {}, clear=True),
            ):
                selected = analyzer_setup.Selection(("osv",), ("npm",))
                self.assertFalse(analyzer_setup.plan(selected).actionable)
                refreshed = analyzer_setup.plan(selected, refresh=True)
                self.assertEqual(refreshed.tools, ())
                self.assertEqual(refreshed.ecosystems, ("npm",))
                self.assertEqual(refreshed.download_bytes, 0)
                self.assertEqual(refreshed.database_bytes, archive.stat().st_size)


if __name__ == "__main__":
    unittest.main()
