"""Build the signed-local macOS Finder bundle from the committed revision."""
import argparse
from hashlib import file_digest
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import sysconfig
import tarfile
from tempfile import TemporaryDirectory
import tomllib

from build_release import git


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    arch = platform.machine()
    if sys.platform != "darwin" or arch not in {"arm64", "x86_64"} or sys.version_info[:2] != (3, 12):
        parser.error("Use native CPython 3.12 with Tk on Apple Silicon or Intel macOS.")
    if git("status", "--porcelain", "--untracked-files=no"):
        parser.error("Commit tracked changes before building.")
    revision = git("rev-parse", "HEAD")
    version = tomllib.loads(git("show", f"{revision}:pyproject.toml"))["project"]["version"]
    if not version or not all(char.isascii() and (char.isalnum() or char == ".") for char in version):
        parser.error("Invalid version.")
    output = args.output.resolve()
    if output.exists():
        parser.error("Choose a new output directory.")
    archive_name = f"AI-Defender-{version}-macos-{arch}.zip"
    with TemporaryDirectory(prefix="ad-macos-build-") as directory:
        work = Path(directory)
        source = work / "source.tar"
        git("archive", "--format=tar", "--prefix=source/", f"--output={source}", revision)
        with tarfile.open(source) as archive:
            archive.extractall(work, filter="data")
        checkout = work / "source"
        subprocess.run(
            [sys.executable, "-I", "-B", "-m", "PyInstaller", "--log-level", "WARN",
             "--workpath", str(work / "build"), "--distpath", str(work / "dist"),
             str(checkout / "scripts/macos.spec")],
            cwd=checkout, env=dict(os.environ, PYINSTALLER_CONFIG_DIR=str(work / "pyinstaller")), check=True,
        )
        stage = work / "stage"
        stage.mkdir()
        bundle = stage / "AI-Defender.app"
        (work / "dist/AI-Defender.app").rename(bundle)
        subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(bundle)], check=True)
        for filename in ("LICENSE", "NOTICE"):
            shutil.copyfile(checkout / filename, stage / filename)
        python_license = Path(sysconfig.get_path("stdlib")) / "LICENSE.txt"
        if python_license.is_file():
            shutil.copyfile(python_license, stage / "LICENSE-Python.txt")
        (stage / "REVISION.txt").write_text(f"{revision}\n", encoding="ascii")
        payload = work / archive_name
        subprocess.run(["/usr/bin/ditto", "-c", "-k", "--sequesterRsrc", str(stage), str(payload)], check=True)
        with payload.open("rb") as stream:
            checksum = file_digest(stream, "sha256").hexdigest()
        output.mkdir()
        shutil.copyfile(payload, output / archive_name)
        (output / (archive_name + ".sha256")).write_text(f"{checksum}  {archive_name}\n", encoding="ascii")
    print(f"Built {archive_name} from {revision}.", flush=True)


if __name__ == "__main__":
    main()
