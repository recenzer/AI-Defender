"""Verify update discovery and both portable archive layouts without network access."""
from hashlib import sha256
from io import BytesIO
from itertools import count
import json
import os
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

from aidefender import updates


def metadata(version="1.10.0", **fields):
    release = updates.Release(version, f"AI-Defender-{version}-windows-x64.zip")
    asset = dict(name=release.filename, digest="sha256:" + "a" * 64, size=1, state="uploaded",
                 browser_download_url=release.download_url)
    return dict(tag_name=f"v{version}", draft=False, prerelease=False, assets=[asset]) | fields


class PortableUpdates(unittest.TestCase):
    def lookup(self, document, installed="1.9.9"):
        with patch.object(updates, "_open", return_value=BytesIO(json.dumps(document).encode())), \
                patch.object(updates, "_package_format", return_value=("windows-x64.zip", ".exe")), \
                patch.object(updates, "_native_format", return_value=updates._WINDOWS_SETUP):
            return updates.latest_release(installed)

    def test_selects_newer_stable_version_and_exact_platform_archive(self):
        release = self.lookup(metadata())
        self.assertEqual(release.version, "1.10.0")
        self.assertEqual(release.filename, "AI-Defender-1.10.0-windows-x64.zip")
        self.assertIsNone(self.lookup(metadata("1.9.8")))
        self.assertIsNone(self.lookup(metadata("1.9.9")))
        with self.assertRaises(updates.UpdateError):
            self.lookup(metadata(prerelease=True))

    def test_prefers_verified_windows_setup_over_the_portable_archive(self):
        doc = metadata()
        archive, = doc["assets"]
        setup = updates.Release("1.10.0", "AI-Defender-1.10.0-windows-x64-Setup.exe")
        asset = dict(archive, name=setup.filename, browser_download_url=setup.download_url)
        doc["assets"] = [archive, asset]
        self.assertTrue(self.lookup(doc).native_installer)
        doc["assets"] = [archive, dict(asset, digest=None)]
        self.assertEqual(self.lookup(doc).filename, archive["name"])

    def test_windows_setup_stages_only_the_verified_file(self):
        payload = b"installed by a separate installer"
        release = updates.Release("90.0.0", "AI-Defender-90.0.0-windows-x64-Setup.exe",
                                  "sha256:" + sha256(payload).hexdigest(), len(payload))
        with TemporaryDirectory() as temporary:
            stage = Path(temporary)
            current = stage / "Program Files" / "AI-Defender.exe"
            download = stage / "download"

            def create_stage(**_):
                download.mkdir()
                return str(download)

            with patch.object(updates, "_package_format", return_value=("windows-x64.zip", ".exe")), \
                    patch.object(updates, "_native_format", return_value=updates._WINDOWS_SETUP), \
                    patch.object(updates, "mkdtemp", side_effect=create_stage):
                for body, reason in ((b"x" * len(payload), "integrity"), (payload[:-1], "integrity"),
                                     (payload, None)):
                    with self.subTest(reason=reason), patch.object(updates, "_open", return_value=BytesIO(body)):
                        if reason:
                            with self.assertRaisesRegex(updates.UpdateError, reason):
                                updates.install_release(release, current)
                            self.assertFalse(download.exists())
                        else:
                            launcher = updates.install_release(release, current)
                            self.assertEqual(launcher, download / release.filename)
                            self.assertEqual(launcher.read_bytes(), payload)
                    self.assertFalse(current.parent.exists())

    def test_native_assets_match_platform_and_architecture(self):
        doc = metadata()
        doc["assets"] = []
        for suffix in updates._NATIVE_FORMATS.values():
            release = updates.Release("1.10.0", f"AI-Defender-1.10.0-{suffix}")
            doc["assets"].append(dict(name=release.filename, digest="sha256:" + "a" * 64, size=1,
                                      state="uploaded", browser_download_url=release.download_url))
        for (system, arch), suffix in updates._NATIVE_FORMATS.items():
            with self.subTest(system=system, arch=arch), \
                    patch.object(updates.sys, "platform", system), \
                    patch.object(updates.platform, "machine", return_value=arch), \
                    patch.object(updates, "_open", return_value=BytesIO(json.dumps(doc).encode())):
                self.assertEqual(updates.latest_release("1.9.9").filename, f"AI-Defender-1.10.0-{suffix}")

    @unittest.skipUnless(sys.platform == "linux", "AppImage replacement uses Linux sockets and processes")
    def test_appimage_replacement_requires_a_readiness_signal(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            current = work / "AI-Defender.AppImage"
            original = b"\x7fELF1234AI\x02old"
            current.write_bytes(original)
            stage = work / "download"
            stage.mkdir()
            image = stage / "AI-Defender-90.0.0-linux-x86_64.AppImage"
            image.write_bytes(b"new")
            release = updates.Release("90.0.0", image.name)
            launch = updates.launch_update

            def start_child(script):
                def start(executable, *, appimage_ready):
                    self.assertEqual(executable, current)
                    self.assertEqual(executable.read_bytes(), b"new")
                    backup, = work.glob(".aidefender-update-*/previous.AppImage")
                    self.assertEqual(backup.read_bytes(), original)
                    return launch(Path(sys.executable), "-c", script, appimage_ready=appimage_ready)
                return start

            with patch.dict(os.environ, {"APPIMAGE": str(current)}), \
                    patch.object(updates, "_native_format", return_value=updates._LINUX_APPIMAGE):
                with patch.object(updates, "launch_update", side_effect=OSError):
                    with self.assertRaises(OSError):
                        updates.launch_native(release, image)
                self.assertEqual(current.read_bytes(), original)
                for script in ("raise SystemExit(1)", "import time; time.sleep(20)"):
                    with self.subTest(script=script), \
                            patch.object(updates, "launch_update", side_effect=start_child(script)), \
                            patch.object(updates, "_APPIMAGE_STARTUP_TIMEOUT", 1):
                        with self.assertRaisesRegex(updates.UpdateError, "startup"):
                            updates.launch_native(release, image)
                        self.assertEqual(current.read_bytes(), original)
                        self.assertEqual(list(work.glob(".aidefender-update-*")), [])
                root = Path(__file__).resolve().parents[1]
                ready_script = (f"import sys, time; sys.path.insert(0, {str(root)!r}); "
                                "from aidefender.updates import report_appimage_ready; "
                                "report_appimage_ready(); time.sleep(20)")
                with patch.object(updates, "launch_update", side_effect=start_child(ready_script)):
                    process = updates.launch_native(release, image)
                try:
                    self.assertIsNone(process.poll())
                finally:
                    process.terminate()
                    process.wait(timeout=5)
                self.assertEqual(current.read_bytes(), b"new")
                self.assertTrue(os.access(current, os.X_OK))
                self.assertFalse(image.exists())
                self.assertEqual(list(work.glob(".aidefender-update-*")), [])

    def test_missing_digest_or_unexpected_url_keeps_only_the_release_page(self):
        doc = metadata()
        for key, value in (("digest", None), ("browser_download_url", "https://example.org/package")):
            with self.subTest(key=key):
                altered = dict(doc["assets"][0], **{key: value})
                release = self.lookup(dict(doc, assets=[altered]))
                self.assertEqual(release.filename, "")
                self.assertEqual(release.page, "https://github.com/recenzer/AI-Defender/releases/tag/v1.10.0")

    def test_rejects_unexpected_redirect_destinations(self):
        handler = updates._Redirects(updates._GITHUB_DOWNLOAD_HOSTS)
        for url in ("http://github.com/asset", "https://github.com@other.example/asset",
                    "https://other.example/asset"):
            with self.subTest(url=url), self.assertRaisesRegex(updates.UpdateError, "redirect"):
                handler.redirect_request(None, None, 302, "", {}, url)

    def build_archive(self, stage, windows, extra=None):
        suffix = ".exe" if windows else ""
        files = [f"AI-Defender/AI-Defender{suffix}", f"AI-Defender/aidefender-cli{suffix}",
                 "AI-Defender/_internal/aidefender/runtime/snapshot_cli.mjs"]
        format_name = "windows-x64.zip" if windows else "linux-x86_64.tar.gz"
        archive = stage / f"AI-Defender-90.0.0-{format_name}"
        if windows:
            with zipfile.ZipFile(archive, "w") as bundle:
                for file in files + ([extra] if extra else []):
                    bundle.writestr(file, b"test")
        else:
            with tarfile.open(archive, "w:gz") as bundle:
                for directory in ("AI-Defender", "AI-Defender/_internal"):
                    member = tarfile.TarInfo(directory)
                    member.type = tarfile.DIRTYPE
                    member.mode = 0o755
                    bundle.addfile(member)
                for file in files:
                    member = tarfile.TarInfo(file)
                    member.mode = 0o755
                    member.size = 4
                    bundle.addfile(member, BytesIO(b"test"))
                member = tarfile.TarInfo("AI-Defender/_internal/alias")
                member.type = tarfile.SYMTYPE
                member.linkname = extra or "aidefender/runtime/snapshot_cli.mjs"
                bundle.addfile(member)
        payload = archive.read_bytes()
        release = updates.Release("90.0.0", archive.name, "sha256:" + sha256(payload).hexdigest(), len(payload))
        return suffix, format_name, release, payload

    def test_install_preserves_old_build_and_resolves_shared_tools(self):
        for windows in (True, False):
            if not windows and os.name == "nt":
                # Real Linux tar permissions and links are covered on Linux, without Windows link privileges.
                continue
            with self.subTest(windows=windows), TemporaryDirectory() as temporary:
                stage = Path(temporary)
                suffix, format_name, release, payload = self.build_archive(stage, windows)
                current = stage / ("AI-Defender" + suffix)
                current.write_bytes(b"old executable")
                with patch.object(updates, "_package_format", return_value=(format_name, suffix)), \
                        patch.object(updates, "_open", side_effect=lambda *args: BytesIO(payload)):
                    launcher = updates.install_release(release, current)
                    self.assertEqual(launcher.read_bytes(), b"test")
                    self.assertEqual(current.read_bytes(), b"old executable")
                    self.assertEqual(updates.installation_root(launcher), stage)
                    self.assertEqual([entry.name for entry in (stage / "updates").iterdir()], ["90.0.0"])
                    if not windows:
                        self.assertTrue(os.access(launcher, os.X_OK))
                        self.assertEqual((launcher.parent / "_internal/alias").read_bytes(), b"test")
                    with self.assertRaisesRegex(updates.UpdateError, "exists"):
                        updates.install_release(release, current)

    def test_progress_and_cancellation_during_download_or_extraction_leave_no_update(self):
        class SmallChunks(BytesIO):
            def read1(self, size=-1):
                return self.read(32)

        with TemporaryDirectory() as temporary:
            stage = Path(temporary)
            suffix, format_name, release, payload = self.build_archive(stage, True)
            current = stage / ("AI-Defender" + suffix)
            current.write_bytes(b"old executable")
            for stop_phase in ("download", "extract", None):
                with self.subTest(stop_phase=stop_phase):
                    events = []
                    stopped = False

                    def progress(phase, received, total):
                        nonlocal stopped
                        events.append((phase, received, total))
                        if phase == stop_phase and (phase != "download" or received > 0):
                            stopped = True

                    with patch.object(updates, "_package_format", return_value=(format_name, suffix)), \
                            patch.object(updates, "_open", side_effect=lambda *args: SmallChunks(payload)), \
                            patch.object(updates, "monotonic", side_effect=count(step=0.2)):
                        if stop_phase:
                            with self.assertRaisesRegex(updates.UpdateError, "cancelled"):
                                updates.install_release(release, current, progress=progress, cancelled=lambda: stopped,
                                                        replace=stop_phase == "extract")
                            self.assertEqual(list((stage / "updates").iterdir()), [])
                        else:
                            launcher = updates.install_release(release, current, progress=progress)
                            self.assertTrue(launcher.is_file())
                    self.assertEqual(current.read_bytes(), b"old executable")
                    self.assertEqual(events[0], ("download", 0, release.size))
                    self.assertTrue(any(0 < received < total for phase, received, total in events if phase == "download"))
                    if stop_phase != "download":
                        self.assertIn(("download", release.size, release.size), events)
                        self.assertEqual(events[-2:], [("verify", release.size, release.size), ("extract", 0, 0)])

    def test_bad_digest_short_download_and_archive_paths_do_not_install(self):
        with TemporaryDirectory() as temporary:
            stage = Path(temporary)
            suffix, format_name, release, payload = self.build_archive(stage, True, "AI-Defender/../escape")
            current = stage / "AI-Defender.exe"
            current.write_bytes(b"old executable")
            with patch.object(updates, "_package_format", return_value=(format_name, suffix)):
                for body, reason in ((b"x" * len(payload), "integrity"), (payload[:-1], "integrity"),
                                     (payload, "archive")):
                    with self.subTest(reason=reason), \
                            patch.object(updates, "_open", return_value=BytesIO(body)), \
                            self.assertRaisesRegex(updates.UpdateError, reason):
                        updates.install_release(release, current)
            self.assertEqual(list((stage / "updates").iterdir()), [])
            self.assertFalse((stage / "escape").exists())

    @unittest.skipIf(os.name == "nt", "Linux tar links")
    def test_linux_rejects_links_outside_bundle(self):
        with TemporaryDirectory() as temporary:
            stage = Path(temporary)
            suffix, format_name, release, payload = self.build_archive(stage, False, "../../../escape")
            current = stage / "AI-Defender"
            current.write_bytes(b"old executable")
            with patch.object(updates, "_package_format", return_value=(format_name, suffix)), \
                    patch.object(updates, "_open", return_value=BytesIO(payload)), \
                    self.assertRaises(tarfile.FilterError):
                updates.install_release(release, current)
            self.assertEqual(list((stage / "updates").iterdir()), [])


    def test_replacement_retains_tools_and_rolls_back_if_restart_fails(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            suffix, format_name, release, payload = self.build_archive(root, True)
            current = root / ("AI-Defender" + suffix)
            current.write_bytes(b"old executable")
            cli = root / "aidefender-cli.exe"
            cli.write_bytes(b"old cli")
            (root / "_internal").mkdir()
            (root / "_internal" / "old").touch()
            (root / "tools").mkdir()
            (root / "tools" / "keep").touch()
            with patch.object(updates, "_package_format", return_value=(format_name, suffix)), \
                    patch.object(updates, "_open", side_effect=lambda *args: BytesIO(payload)):
                staged = updates.install_release(release, current, replace=True)
                with patch.object(updates, "launch_update", side_effect=OSError), self.assertRaises(OSError):
                    updates.replace_build(staged, current, "", updates.launcher_digest(current))
                self.assertEqual(current.read_bytes(), b"old executable")
                self.assertEqual(cli.read_bytes(), b"old cli")
                self.assertTrue((root / "_internal" / "old").is_file())
                with patch.object(updates, "launch_update") as launch:
                    with self.assertRaisesRegex(updates.UpdateError, "changed"):
                        updates.replace_build(staged, current, "Notes", "0" * 64)
                    updates.replace_build(staged, current, "Notes", updates.launcher_digest(current))
                self.assertEqual(current.read_bytes(), b"test")
                self.assertEqual(cli.read_bytes(), b"test")
                self.assertTrue((root / "tools" / "keep").is_file())
                launch.assert_called_once_with(current, "--update-complete", str(os.getpid()),
                                               str(staged.parent.parent), "Notes")
                with patch.object(updates, "_wait_for_exit", return_value=None):
                    updates.clean_replacement(current, staged.parent.parent, 1)
                self.assertFalse(staged.parent.parent.exists())
