"""Check the exact Linux archive in a fresh directory without Python on PATH."""

import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
from shutil import which
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import tomllib

from build_release import git
from verify_release import ROOT, replay, require, run


def check_desktop(launcher, scratch, clean, version):
    xdotool = which("xdotool")
    require(xdotool and os.environ.get("DISPLAY"), "Provide xdotool and an X11 display for desktop verification.")
    home = scratch / "desktop-home"
    home.mkdir()
    env = {key: value for key, value in clean.items() if not key.startswith("XDG_")}
    env["HOME"] = str(home)
    env["AIDEFENDER_NO_UPDATE_CHECK"] = "1"
    env["AIDEFENDER_NO_CLI_SETUP"] = "1"
    if "XAUTHORITY" not in env:
        env["XAUTHORITY"] = str(Path.home() / ".Xauthority")
    title = "^AI-Defender " + re.escape(version) + "$"
    with (scratch / "desktop.log").open("w+", encoding="utf-8", errors="replace") as log:
        with subprocess.Popen([launcher], cwd=scratch, env=env, stdout=log, stderr=subprocess.STDOUT) as desktop:
            try:
                deadline = monotonic() + 15
                while desktop.poll() is None and monotonic() < deadline:
                    windows = subprocess.run([xdotool, "search", "--onlyvisible", "--name", title],
                                             capture_output=True, timeout=5)
                    if windows.returncode == 0 and windows.stdout.strip() and desktop.poll() is None:
                        print(f"{launcher.name}: opened its main window on X11.", flush=True)
                        return
                    sleep(0.1)
                log.seek(0)
                require(False, f"Desktop window did not appear (exit status {desktop.poll()}).\n{log.read()[-1800:]}")
            finally:
                if desktop.poll() is None:
                    desktop.terminate()
                    try:
                        desktop.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        desktop.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--desktop", action="store_true", help="require the bundled desktop window on X11")
    args = parser.parse_args()
    require(sys.platform == "linux", "Verify the archive on Linux.")
    source = args.archive.resolve(strict=True)
    with source.open("rb") as stream:
        digest = file_digest(stream, "sha256").hexdigest()
    require(source.with_name(source.name + ".sha256").read_text(encoding="ascii").strip() ==
            f"{digest}  {source.name}", "Archive checksum mismatch.")
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    clean = {key: value for key, value in os.environ.items()
             if not key.upper().startswith(("PYTHON", "AIDEFENDER", "GIT_", "LD_", "TCL_", "TK_"))}
    clean["PATH"] = ""
    with TemporaryDirectory(prefix="ad-linux-verify-") as directory:
        scratch = Path(directory)
        with tarfile.open(source) as archive:
            members = archive.getmembers()
            require(all(Path(item.name).parts[:1] == ("AI-Defender",) for item in members), "Wrong archive layout.")
            archive.extractall(scratch, filter="data")
        bundle = scratch / "AI-Defender"
        require((bundle / "REVISION.txt").read_text(encoding="ascii").strip() == git("rev-parse", "HEAD"),
                "Archive revision differs from the checkout.")
        cli = bundle / "aidefender-cli"
        desktop = bundle / "AI-Defender"
        require(os.access(desktop, os.X_OK), "Desktop entry point is not executable.")
        require(run([cli, "--version"], scratch, env=clean).stdout.strip() == version, "CLI version mismatch.")
        if args.desktop:
            check_desktop(desktop, scratch, clean, version)
        project = scratch / "Мой проект"
        project.mkdir()
        config = project / ".npmrc"
        for content, code in ((b"strict-ssl=false\n", 1), (b"strict-ssl=true\n", 0), (b"\xff", 2)):
            config.write_bytes(content)
            result = run([cli, "scan", project, "--strict", "--format", "json"], scratch, env=clean, code=code)
            report = json.loads(result.stdout)
            expected = ["CFG-PACKAGE-TLS-VERIFY-OFF"] if code == 1 else []
            require([item["rule"] for item in report["findings"]] == expected, "Unexpected project findings.")
            require(report["incomplete"] == (code == 2), "Incorrect incomplete status.")
            require(config.read_bytes() == content, "The project changed during the scan.")

        executable = which("git")
        require(executable, "A trusted system Git executable is required for verification.")
        history = scratch / "history"
        fixture_env = dict(clean, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        run([executable, "init", "--template=", history], scratch, env=fixture_env)
        (history / "sample.txt").write_text("-----BEGIN PRIVATE KEY-----\nsynthetic test marker\n", encoding="ascii")
        run([executable, "add", "sample.txt"], history, env=fixture_env)
        run([executable, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "commit.gpgsign=false", "commit", "-m", "Local fixture"], history, env=fixture_env)
        history_report = json.loads(run([cli, "git-secrets", history, "--git", executable], scratch,
                                        env=clean, code=1).stdout)
        require(history_report["status"] == "blocked" and not history_report["gaps"],
                "The packaged CLI could not inspect local Git history.")

        catalog = json.loads(run([cli, "rules", "--format", "json"], scratch, env=clean).stdout)
        replay(cli, ROOT, clean, catalog)
    print(f"Verified the Linux {version} archive, checksum and scan results without Python on PATH.")


if __name__ == "__main__":
    main()
