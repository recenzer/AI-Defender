"""Verify the ZIP or disk image and open the unpacked app via macOS Launch Services."""
import argparse
from hashlib import file_digest
import os
from pathlib import Path
import platform
import plistlib
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from time import monotonic, sleep
import tomllib

from build_release import ROOT, git
from verify_installer_update import verified_update


def command(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--screenshot", type=Path)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("Verify the app on macOS.")
    archive = args.archive.resolve(strict=True)
    with archive.open("rb") as stream:
        checksum = file_digest(stream, "sha256").hexdigest()
    if archive.with_name(archive.name + ".sha256").read_text(encoding="ascii").strip() != f"{checksum}  {archive.name}":
        raise SystemExit("Package checksum mismatch.")
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]

    with TemporaryDirectory(prefix="ad-macos-verify-") as temporary:
        work = Path(temporary)
        if archive.suffix == ".dmg":
            mount = work / "mounted"
            mount.mkdir()
            with verified_update(archive) as (_, staged):
                command("/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, staged)
                try:
                    assert (mount / "Applications").readlink() == Path("/Applications")
                    command("/usr/bin/ditto", mount / "AI-Defender.app", work / "AI-Defender.app")
                    (work / "REVISION.txt").write_bytes((mount / "REVISION.txt").read_bytes())
                finally:
                    command("/usr/bin/hdiutil", "detach", mount)
            node = work / "AI-Defender.app" / "Contents" / "Resources" / "site" / "node"
            sys.path.insert(0, str(ROOT))
            from aidefender.tool_files import platform_tool
            spec = platform_tool("node")
            with node.open("rb") as stream:
                assert file_digest(stream, "sha256").hexdigest() == spec.sha256
            assert command(node, "--version", capture_output=True, text=True).stdout.strip() == f"v{spec.version}"
        else:
            command("/usr/bin/ditto", "-x", "-k", archive, work)
        if (work / "REVISION.txt").read_text(encoding="ascii").strip() != git("rev-parse", "HEAD"):
            raise SystemExit("Archive revision differs from the checkout.")
        bundle = work / "AI-Defender.app"
        info = plistlib.loads((bundle / "Contents" / "Info.plist").read_bytes())
        assert info["CFBundleIdentifier"] == "io.github.recenzer.ai-defender"
        assert info["CFBundleShortVersionString"] == version
        executable = bundle / "Contents" / "MacOS" / info["CFBundleExecutable"]
        command("/usr/bin/codesign", "--verify", "--deep", "--strict", bundle)
        architecture = command("/usr/bin/lipo", "-archs", executable, capture_output=True, text=True).stdout.strip()
        if architecture != platform.machine():
            raise SystemExit(f"Unexpected executable architecture: {architecture}")

        fixture = work / "Example project"
        fixture.mkdir()
        (fixture / "compose.yaml").write_text("services:\n  web:\n    privileged: true\n", encoding="utf-8")
        helper = work / "find-window"
        command("/usr/bin/swiftc", ROOT / "scripts/macos_window.swift", "-o", helper)
        env = dict(os.environ, PATH="/usr/bin:/bin", AIDEFENDER_NO_UPDATE_CHECK="1", AIDEFENDER_NO_CLI_SETUP="1")
        result = command(executable, "--cli", "--version", capture_output=True, text=True, env=env)
        assert result.stdout.strip() == version
        from aidefender.cli_path import install_unix_cli

        cli_home = work / "Terminal Home"
        cli_home.mkdir()
        shell_env = dict(env, HOME=str(cli_home), ZDOTDIR=str(cli_home))
        with patch.dict(os.environ, shell_env, clear=True):
            install_unix_cli(executable, cli_home, "zsh")
        result = command("/bin/zsh", "-f", "-c", 'source "$HOME/.zshrc"; aidefender-cli --version',
                         capture_output=True, text=True, env=shell_env)
        assert result.stdout.strip() == version
        command("/usr/bin/open", "-n", bundle, "--args", fixture, env=env)
        pid = None
        try:
            until = monotonic() + 30
            while monotonic() < until:
                result = subprocess.run([helper], capture_output=True, text=True, timeout=5)
                if result.returncode == 0:
                    pid, window_id = map(int, result.stdout.split())
                    break
                sleep(.25)
            else:
                raise SystemExit("No visible window from the app started through Launch Services.")
            print(f"Native {architecture} app opened a visible window from {archive.name}.", flush=True)
            if args.screenshot:
                sleep(1.5)
                command("/usr/sbin/screencapture", "-x", "-l", window_id, args.screenshot)
                if not args.screenshot.is_file() or args.screenshot.stat().st_size < 4096:
                    raise SystemExit("Window screenshot is missing or unexpectedly small.")
        finally:
            if pid is not None:
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass


if __name__ == "__main__":
    main()
