"""Exercise the native update path with a real installer from the current build."""
from contextlib import contextmanager
from hashlib import file_digest
import json
from io import BytesIO
import os
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aidefender import __version__, updates
from aidefender.cli_path import install_unix_cli, remove_unix_cli


BASELINE = "1.2.0"
# Published asset digests from GitHub Release v1.2.0.
BASELINE_DIGESTS = {
    "linux-x86_64.AppImage": "7516bee046ac4a820446e610e1341df8a5a2600bd245408c2ba538e9a97efdd9",
    "macos-arm64.dmg": "30fa279b0fca5612ca19a19951719bdd60719ad4fec0a47b54b95a4b93f6c38b",
    "macos-x86_64.dmg": "9dc986976c7fb767d83ca4a47d5241a086ca20cf3e641aaed62e22b31ce3e666",
    "windows-x64-Setup.exe": "216ee0b007cb922ae121f5da7890df00a87d81232f5e285bac22e445c03d7a5f",
}


def baseline_name():
    platform_format = updates._native_format()
    if platform_format and updates._version_key(__version__) > updates._version_key(BASELINE):
        return f"AI-Defender-{BASELINE}-{platform_format}"
    return ""


def baseline_package(path):
    if path is None:
        return None
    expected = baseline_name()
    if not expected or path.name != expected:
        expected = f"AI-Defender-{BASELINE}-{updates._native_format()}"
        raise SystemExit(f"Provide {expected} and an installer newer than {BASELINE}.")
    path = path.resolve(strict=True)
    with path.open("rb") as stream:
        digest = file_digest(stream, "sha256").hexdigest()
    if digest != BASELINE_DIGESTS[updates._native_format()]:
        raise SystemExit(f"Published baseline checksum mismatch for {path.name}.")
    return path


@contextmanager
def unix_cli(executable, scratch, env, shell):
    home = scratch / "Terminal Home"
    home.mkdir()
    profile = home / (".bashrc" if shell == "bash" else ".zshrc")
    original = b"# User shell settings\n"
    profile.write_bytes(original)
    shell_env = dict(env, HOME=str(home), ZDOTDIR=str(home), PATH="/usr/bin:/bin")
    with patch.dict(os.environ, shell_env, clear=True):
        install_unix_cli(executable, home, shell)
        installed = profile.read_bytes()
        install_unix_cli(executable, home, shell)
        assert profile.read_bytes() == installed

    def cli_version(version):
        result = subprocess.run(
            [f"/bin/{shell}", "-c", f'. "$HOME/{profile.name}"; aidefender-cli --version'],
            env=shell_env, capture_output=True, text=True, timeout=30, check=True,
        )
        assert result.stdout.strip() == version

    try:
        yield cli_version
    finally:
        with patch.dict(os.environ, shell_env, clear=True):
            remove_unix_cli(home, shell)
        assert profile.read_bytes() == original
        assert not (home / ".local/bin/aidefender-cli").exists()


@contextmanager
def verified_update(installer, *, installed="0.0.0"):
    filename = installer.name
    digest, recorded = installer.with_name(filename + ".sha256").read_text(encoding="ascii").strip().split("  ")
    assert recorded == filename
    release = updates.Release(__version__, filename, f"sha256:{digest}", installer.stat().st_size)
    metadata = dict(tag_name=f"v{release.version}", draft=False, prerelease=False, assets=[
        dict(name=filename, size=release.size, digest=release.digest, state="uploaded",
             browser_download_url=release.download_url),
    ])
    with patch.object(updates, "_open", side_effect=[BytesIO(json.dumps(metadata).encode()), installer.open("rb")]):
        detected = updates.latest_release(installed)
        assert detected == release
        staged = updates.install_release(detected, Path(sys.executable), installed=installed)
    try:
        yield detected, staged
    finally:
        shutil.rmtree(staged.parent, ignore_errors=True)


if __name__ == "__main__":
    print(baseline_name())
