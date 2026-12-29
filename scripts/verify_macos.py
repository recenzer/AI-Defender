"""Verify the ZIP or disk image and open the unpacked app via macOS Launch Services."""
import argparse
from contextlib import contextmanager, ExitStack
from hashlib import file_digest
import os
from pathlib import Path
import platform
import plistlib
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import tomllib

from build_release import ROOT, git
from verify_installer_update import BASELINE, baseline_package, unix_cli, verified_update


def command(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def copy_disk_image(archive, work):
    mount = work / "mounted"
    mount.mkdir(exist_ok=True)
    command("/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, archive)
    try:
        assert (mount / "Applications").readlink() == Path("/Applications")
        command("/usr/bin/ditto", mount / "AI-Defender.app", work / "AI-Defender.app")
        (work / "REVISION.txt").write_bytes((mount / "REVISION.txt").read_bytes())
    finally:
        command("/usr/bin/hdiutil", "detach", mount)


def bundle_info(bundle):
    return plistlib.loads((bundle / "Contents" / "Info.plist").read_bytes())


@contextmanager
def open_window(bundle, helper, fixture, env):
    command("/usr/bin/open", "-n", bundle, "--args", fixture, env=env)
    pid = None
    try:
        deadline = monotonic() + 30
        while monotonic() < deadline:
            result = subprocess.run([helper, bundle], capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                pid, window_id = map(int, result.stdout.split())
                yield window_id
                return
            sleep(.25)
        raise SystemExit("No visible window from the app started through Launch Services.")
    finally:
        if pid is not None:
            stop_window(helper, bundle, pid)


def stop_window(helper, bundle, pid):
    # Launch Services identifies the exact app instance and ignores reaped processes.
    args = [helper, bundle, str(pid)]
    for action, timeout in (("terminate", 8), ("force", 5)):
        request = subprocess.run([*args, action], timeout=5)
        if request.returncode == 1:
            return
        if request.returncode not in (0, 3):
            raise SystemExit("Unable to request shutdown of the test app.")
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            status = subprocess.run(args, timeout=5).returncode
            if status == 1:
                return
            if status != 0:
                raise SystemExit("Unable to verify shutdown of the test app.")
            sleep(.25)
    raise SystemExit("The test app is still running after shutdown.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--screenshot", type=Path)
    parser.add_argument("--baseline", type=Path, help=f"upgrade a published v{BASELINE} disk image")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("Verify the app on macOS.")
    archive = args.archive.resolve(strict=True)
    with archive.open("rb") as stream:
        checksum = file_digest(stream, "sha256").hexdigest()
    if archive.with_name(archive.name + ".sha256").read_text(encoding="ascii").strip() != f"{checksum}  {archive.name}":
        raise SystemExit("Package checksum mismatch.")
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    baseline = baseline_package(args.baseline)
    if baseline and archive.suffix != ".dmg":
        parser.error("--baseline requires a disk image for the update.")

    with TemporaryDirectory(prefix="ad-macos-verify-") as temporary, ExitStack() as cleanup:
        work = Path(temporary)
        bundle = work / "AI-Defender.app"
        env = dict(os.environ, PATH="/usr/bin:/bin", AIDEFENDER_NO_UPDATE_CHECK="1", AIDEFENDER_NO_CLI_SETUP="1")
        fixture = work / "Example project"
        fixture.mkdir()
        (fixture / "compose.yaml").write_text("services:\n  web:\n    privileged: true\n", encoding="utf-8")
        helper = work / "find-window"
        command("/usr/bin/swiftc", ROOT / "scripts/macos_window.swift", "-o", helper)
        if baseline:
            copy_disk_image(baseline, work)
            old_info = bundle_info(bundle)
            assert old_info["CFBundleShortVersionString"] == BASELINE
            with open_window(bundle, helper, fixture, env):
                print(f"Published macOS v{BASELINE} opened a visible window.", flush=True)
            previous_executable = bundle / "Contents/MacOS" / old_info["CFBundleExecutable"]
            cli_version = cleanup.enter_context(unix_cli(previous_executable, work, env, "zsh"))
            bundle.rename(work / "Previous AI-Defender.app")
        if archive.suffix == ".dmg":
            with verified_update(archive, installed=BASELINE if baseline else "0.0.0") as (_, staged):
                copy_disk_image(staged, work)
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
        info = bundle_info(bundle)
        assert info["CFBundleIdentifier"] == "io.github.recenzer.ai-defender"
        assert info["CFBundleShortVersionString"] == version
        executable = bundle / "Contents" / "MacOS" / info["CFBundleExecutable"]
        command("/usr/bin/codesign", "--verify", "--deep", "--strict", bundle)
        architecture = command("/usr/bin/lipo", "-archs", executable, capture_output=True, text=True).stdout.strip()
        if architecture != platform.machine():
            raise SystemExit(f"Unexpected executable architecture: {architecture}")

        result = command(executable, "--cli", "--version", capture_output=True, text=True, env=env)
        assert result.stdout.strip() == version
        if not baseline:
            cli_version = cleanup.enter_context(unix_cli(executable, work, env, "zsh"))
        cli_version(version)
        with open_window(bundle, helper, fixture, env) as window_id:
            print(f"Native {architecture} app opened a visible window from {archive.name}.", flush=True)
            if args.screenshot:
                sleep(1.5)
                command("/usr/sbin/screencapture", "-x", "-l", window_id, args.screenshot)
                if not args.screenshot.is_file() or args.screenshot.stat().st_size < 4096:
                    raise SystemExit("Window screenshot is missing or unexpectedly small.")


if __name__ == "__main__":
    main()
