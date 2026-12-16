"""Smoke-test the installed Windows payload or the Linux AppImage on a test runner."""
import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import patch
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from package_installers import check_sidecar, digest, ROOT
from verify_linux import check_desktop
from verify_installer_update import BASELINE, baseline_package, unix_cli, verified_update

sys.path.insert(0, str(ROOT))
from aidefender import __version__, updates
from aidefender.tool_files import platform_tool


def command(*args, cwd, env, code=0):
    result = subprocess.run([str(x) for x in args], cwd=cwd, env=env, capture_output=True, text=True,
                            timeout=90)
    if result.returncode != code:
        raise RuntimeError(result.stdout + result.stderr)
    return result.stdout.strip()


def node_test(binary, scratch, env):
    spec = platform_tool("node")
    assert binary.stat().st_size == spec.size and digest(binary) == spec.sha256
    assert command(binary, "--version", cwd=scratch, env=env) == "v" + spec.version


def scan_test(cli, scratch, env):
    assert command(*cli, "--version", cwd=scratch, env=env) == __version__
    fixture = scratch / "Fixture project"
    fixture.mkdir()
    config = fixture / ".npmrc"
    config.write_text("strict-ssl=false\n", encoding="ascii")
    report = json.loads(command(*cli, "scan", fixture, "--strict", "--format", "json", cwd=scratch, env=env, code=1))
    assert [finding["rule"] for finding in report["findings"]] == ["CFG-PACKAGE-TLS-VERIFY-OFF"]


def nsis(executable, switch, directory, scratch, env):
    # Both NSIS installation-directory switches consume the unquoted command-line tail.
    subprocess.run(f'"{executable}" /S {switch}={directory}', executable=str(executable),
                   cwd=scratch, env=env, check=True, timeout=90)


def windows(installer, scratch, env, baseline):
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("Run the installer smoke test on a disposable Windows Actions runner.")
    import winreg

    def current_path():
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
                return winreg.QueryValueEx(key, "Path")[0]
        except FileNotFoundError:
            return ""

    install = scratch / "Installed AI-Defender"
    relocated = scratch / "Moved AI-Defender"
    original_path = current_path()
    cli = install / "aidefender-cli.exe"
    sentinel = install / "tools" / "user-data"
    try:
        if baseline:
            nsis(baseline, "/D", install, scratch, env)
            assert command(cli, "--version", cwd=scratch, env=env) == BASELINE
            sentinel.write_text("fixture", encoding="ascii")
        with verified_update(installer, installed=BASELINE if baseline else "0.0.0") as (_, staged):
            nsis(staged, "/D", install, scratch, env)
        if baseline:
            assert sentinel.read_text(encoding="ascii") == "fixture"
        assert (Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/AI-Defender.lnk").is_file()
        node_test(install / "tools/site/node.exe", scratch, env)
        scan_test([cli], scratch, env)
        assert current_path() == original_path
        command(cli, "--enable-cli-path", cwd=scratch, env=env)
        command(cli, "--enable-cli-path", cwd=scratch, env=env)
        sentinel.write_text("fixture", encoding="ascii")
        nsis(installer, "/D", install, scratch, env)
        assert current_path().split(";").count(str(install)) == 1
        assert sentinel.read_text(encoding="ascii") == "fixture"
        terminal = dict(env, PATH=env["PATH"] + ";" + os.path.expandvars(current_path()))
        assert command("cmd.exe", "/D", "/C", "aidefender-cli", "--version",
                       cwd=scratch, env=terminal) == __version__
        with subprocess.Popen([install / "AI-Defender.exe"], cwd=scratch, env=env) as app:
            try:
                deadline = monotonic() + 15
                while monotonic() < deadline and app.poll() is None:
                    handle = command("powershell.exe", "-NoProfile", "-Command",
                                     f"(Get-Process -Id {app.pid}).MainWindowHandle", cwd=scratch, env=env)
                    if int(handle):
                        user32 = ctypes.windll.user32
                        user32.GetWindowDpiAwarenessContext.argtypes = [wintypes.HWND]
                        user32.GetWindowDpiAwarenessContext.restype = wintypes.HANDLE
                        user32.GetAwarenessFromDpiAwarenessContext.argtypes = [wintypes.HANDLE]
                        context = user32.GetWindowDpiAwarenessContext(int(handle))
                        if user32.GetAwarenessFromDpiAwarenessContext(context) != 1:
                            raise RuntimeError("The installed desktop window is not system DPI aware")
                        break
                    sleep(.25)
                else:
                    raise RuntimeError("No visible window after Windows installation")
            finally:
                if app.poll() is None:
                    app.terminate()
                    app.wait(timeout=10)

        # A silent install leaves the optional first-time PATH checkbox unchecked.
        nsis(installer, "/D", relocated, scratch, env)
        entries = current_path().split(";")
        assert str(install) not in entries and entries.count(str(relocated)) == 1
        # Model a fresh terminal using the current registry PATH. Ignore transient
        # entries inherited from the CI parent and Windows path aliases.
        system = Path(env["SYSTEMROOT"]) / "System32"
        terminal = dict(env, PATH=os.pathsep.join((str(system), os.path.expandvars(current_path()))))
        resolved = command(system / "where.exe", "aidefender-cli.exe",
                           cwd=scratch, env=terminal).splitlines()
        assert Path(resolved[0]).samefile(relocated / "aidefender-cli.exe"), resolved
        assert command(system / "cmd.exe", "/D", "/C", "aidefender-cli", "--version",
                       cwd=scratch, env=terminal) == __version__
        nsis(install / "Uninstall.exe", "_?", install, scratch, env)
        assert current_path().split(";").count(str(relocated)) == 1
        assert (Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/AI-Defender.lnk").is_file()
    finally:
        for directory in (relocated, install):
            uninstaller = directory / "Uninstall.exe"
            if uninstaller.is_file():
                nsis(uninstaller, "_?", directory, scratch, env)
    assert not (install / "AI-Defender.exe").exists() and sentinel.is_file()
    assert not (relocated / "AI-Defender.exe").exists()
    assert current_path() == original_path


def linux(installer, scratch, env, baseline):
    image = scratch / "Installed AI-Defender.AppImage"
    shutil.copyfile(baseline or installer, image)
    image.chmod(0o755)
    home = scratch / "Update Home"
    home.mkdir()
    app_env = dict(env, APPIMAGE=str(image), APPIMAGE_EXTRACT_AND_RUN="1", HOME=str(home))
    with unix_cli(image, scratch, app_env, "bash") as cli_version:
        cli_version(BASELINE if baseline else __version__)
        with verified_update(installer, installed=BASELINE if baseline else "0.0.0") as (release, staged), \
                patch.dict(os.environ, app_env, clear=True):
            process = updates.launch_native(release, staged)
            try:
                assert process.poll() is None
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
        cli_version(__version__)
    scan_test([image, "--cli"], scratch, app_env)
    command(image, "--appimage-extract", cwd=scratch, env=env)
    node_test(scratch / "squashfs-root/usr/lib/AI-Defender/tools/site/node", scratch, env)
    check_desktop(image, scratch, dict(env, APPIMAGE_EXTRACT_AND_RUN="1"), __version__)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installer", type=Path)
    parser.add_argument("--baseline", type=Path, help=f"upgrade a published v{BASELINE} native installer")
    args = parser.parse_args()
    installer = args.installer.resolve(strict=True)
    check_sidecar(installer)
    baseline = baseline_package(args.baseline)
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("PYTHON", "AIDEFENDER", "NODE_"))}
    env["AIDEFENDER_NO_UPDATE_CHECK"] = "1"
    env["AIDEFENDER_NO_CLI_SETUP"] = "1"
    if sys.platform == "linux":
        env["PATH"] = "/usr/bin:/bin"
        if "XAUTHORITY" not in env:
            env["XAUTHORITY"] = str(Path.home() / ".Xauthority")
    with TemporaryDirectory(prefix="ad-verify-installer-") as temp:
        {"win32": windows, "linux": linux}[sys.platform](installer, Path(temp), env, baseline)
    print(f"Verified installer, bundled Node and project scan for {installer.name}.")


if __name__ == "__main__":
    main()
