"""Build and verify a release candidate for the current host from committed sources."""
import argparse
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp
import tomllib
import venv

from build_release import ROOT, git


def run(python, *args):
    subprocess.run([str(python), "-E", "-s", "-B", "-X", "utf8", *map(str, args)], cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="new directory for verified files (default: a system temporary directory)")
    parser.add_argument("--use-current-env", action="store_true", help="use an environment with the pinned build tools already installed")
    parser.add_argument("--wheelhouse", type=Path, help="install the pinned tools offline from this directory")
    parser.add_argument("--tk-license", type=Path, help="Linux Tcl/Tk license path when Tk is not in the system location")
    parser.add_argument("--installer", action="store_true", help="also create Setup.exe, a DMG or an AppImage")
    parser.add_argument("--screenshot", action="store_true", help="capture the verified macOS window")
    args = parser.parse_args()
    target = {"win32": "windows", "linux": "linux", "darwin": "macos"}.get(sys.platform)
    if sys.version_info[:2] != (3, 12) or target is None:
        parser.error("Use CPython 3.12 on supported Windows, Linux or macOS.")
    if args.screenshot and target != "macos":
        parser.error("--screenshot is only available for the macOS Finder bundle.")
    if target != "linux" and args.tk_license:
        parser.error("--tk-license is only needed for Linux builds.")
    if args.use_current_env and args.wheelhouse:
        parser.error("--wheelhouse requires a fresh build environment.")
    if git("status", "--porcelain", "--untracked-files=no"):
        parser.error("Commit tracked changes before building.")
    revision = git("rev-parse", "HEAD")
    version = tomllib.loads(git("show", f"{revision}:pyproject.toml"))["project"]["version"]
    windows = sys.platform == "win32"
    output = args.output.resolve() if args.output else None
    if output is not None and (output.exists() or not output.parent.is_dir()):
        parser.error("--output must be a new directory inside an existing parent directory.")

    with TemporaryDirectory(prefix="ad-candidate-", dir=output.parent if output else None) as scratch:
        work = Path(scratch)
        python = Path(sys.executable)
        if not args.use_current_env:
            environment = work / "venv"
            venv.EnvBuilder(with_pip=True).create(environment)
            python = environment / ("Scripts/python.exe" if windows else "bin/python")
            wheelhouse = ["--no-index", "--find-links", args.wheelhouse.resolve(strict=True)] if args.wheelhouse else []
            run(python, "-m", "pip", "--isolated", "install", "--only-binary=:all:", "--require-hashes",
                "-r", ROOT / "scripts" / f"{target}-requirements.txt", *wheelhouse)

        artifacts = work / "release"
        if windows:
            run(python, ROOT / "scripts/build_release.py", "--output", artifacts)
            run(python, ROOT / "scripts/verify_release.py", artifacts)
        elif target == "macos":
            run(python, ROOT / "scripts/build_macos.py", "--output", artifacts)
            screenshot = ["--screenshot", artifacts / f"AI-Defender-macos-{platform.machine()}.png"] if args.screenshot else []
            run(python, ROOT / "scripts/verify_macos.py",
                artifacts / f"AI-Defender-{version}-macos-{platform.machine()}.zip", *screenshot)
        else:
            tk = ["--tk-license", args.tk_license.resolve(strict=True)] if args.tk_license else []
            run(python, ROOT / "scripts/build_linux.py", "--output", artifacts, *tk)
            run(python, ROOT / "scripts/verify_linux.py", artifacts / f"AI-Defender-{version}-linux-x86_64.tar.gz")
        if args.installer:
            run(python, ROOT / "scripts/package_installers.py", artifacts)
        if git("rev-parse", "HEAD") != revision or git("status", "--porcelain", "--untracked-files=no"):
            raise SystemExit("The checkout changed during verification. Build again from a stable revision.")
        if output is None:
            output = Path(mkdtemp(prefix="AI-Defender-release-")) / "release"
        if output.exists():
            raise SystemExit(f"The output directory already exists: {output}")
        artifacts.rename(output)
    print(f"Verified artifacts ({revision}): {output}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Build failed: {error}") from None
