"""Keep release attachments limited to the four checksum-verified installers."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import call, patch

from scripts import publish_release


class PublishReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.version = "1.1.0"
        self.names = {
            "AI-Defender-1.1.0-windows-x64-Setup.exe",
            "AI-Defender-1.1.0-macos-arm64.dmg",
            "AI-Defender-1.1.0-macos-x86_64.dmg",
            "AI-Defender-1.1.0-linux-x86_64.AppImage",
        }
        for index, name in enumerate(sorted(self.names)):
            folder = self.directory / str(index)
            folder.mkdir()
            data = name.encode("ascii")
            (folder / name).write_bytes(data)
            (folder / (name + ".sha256")).write_text(f"{sha256(data).hexdigest()}  {name}\n", encoding="ascii")

    def test_selects_only_installers_and_sends_only_those_four(self):
        for name in ("SHA256SUMS.txt", "AI-Defender-1.1.0-macos-arm64.zip",
                     "AI-Defender-1.1.0-linux-x86_64.tar.gz", "REVISION.txt"):
            (self.directory / name).touch()

        files = publish_release.release_files(self.directory, self.version)
        self.assertEqual(set(files), self.names)
        remote = [{"name": name, "digest": asset[1], "state": "uploaded"} for name, asset in files.items()]
        with patch.object(publish_release, "gh", side_effect=["[]", "", json.dumps(remote)]) as cli:
            publish_release.upload_installers("owner/repo", "v1.1.0", {"id": 7, "draft": True}, files)
        self.assertEqual(
            cli.call_args_list[1],
            call("release", "upload", "v1.1.0", *(str(asset[0]) for asset in files.values()), "--repo", "owner/repo"),
        )

    def test_rejects_modified_installer_before_upload(self):
        installer = next(self.directory.glob("*/*.dmg"))
        installer.write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            publish_release.release_files(self.directory, self.version)

    def test_does_not_publish_over_an_existing_extra_attachment(self):
        files = publish_release.release_files(self.directory, self.version)
        response = json.dumps([{"name": "unrelated.zip", "digest": "sha256:unused", "state": "uploaded"}])
        with patch.object(publish_release, "gh", return_value=response) as cli:
            with self.assertRaisesRegex(ValueError, "Unexpected attachment"):
                publish_release.upload_installers("owner/repo", "v1.1.0", {"id": 7, "draft": True}, files)
        self.assertEqual(cli.call_count, 1)
