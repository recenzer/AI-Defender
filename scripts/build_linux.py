"""Build a native Linux x86-64 archive from the checked-out Git revision."""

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
    parser.add_argument("--output", required=True, type=Path, help="a new release directory")
    parser.add_argument("--tk-license", type=Path, default=Path("/usr/share/doc/libtk8.6/copyright"))
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() != "x86_64" or sys.version_info[:2] != (3, 12):
        raise SystemExit("Build on Linux x86-64 with CPython 3.12 and Tcl/Tk.")
    if git("status", "--porcelain", "--untracked-files=no"):
        raise SystemExit("Commit changes before building the Linux archive.")
    revision = git("rev-parse", "HEAD")
    version = tomllib.loads(git("show", f"{revision}:pyproject.toml"))["project"]["version"]
    if not version or not all(char.isascii() and (char.isalnum() or char == ".") for char in version):
        raise SystemExit("Invalid release version.")
    output = args.output.resolve()
    if output.exists():
        raise SystemExit("Choose a new release directory.")
    name = f"AI-Defender-{version}-linux-x86_64.tar.gz"
    with TemporaryDirectory(prefix="ad-linux-build-") as directory:
        base = Path(directory)
        source = base / "source.tar"
        git("archive", "--format=tar", "--prefix=source/", f"--output={source}", revision)
        with tarfile.open(source) as archive:
            archive.extractall(base, filter="data")
        checkout = base / "source"
        env = dict(os.environ, PYINSTALLER_CONFIG_DIR=str(base / "pyinstaller"),
                   SOURCE_DATE_EPOCH=git("show", "-s", "--format=%ct", revision), PYTHONDONTWRITEBYTECODE="1")
        subprocess.run(
            [sys.executable, "-I", "-B", "-m", "PyInstaller", "--log-level", "WARN",
             "--workpath", str(base / "build"), "--distpath", str(base / "dist"), str(checkout / "scripts/linux.spec")],
            cwd=checkout, env=env, check=True,
        )
        bundle = base / "dist/AI-Defender"
        for launcher in ("AI-Defender", "aidefender-cli"):
            if not (bundle / launcher).is_file() or not os.access(bundle / launcher, os.X_OK):
                raise SystemExit(f"Missing executable: {launcher}")
        if not (bundle / "_internal/aidefender/runtime/snapshot_cli.mjs").is_file():
            raise SystemExit("Missing HTTPS collector.")
        for filename in ("LICENSE", "NOTICE"):
            shutil.copyfile(checkout / filename, bundle / filename)
        shutil.copyfile(checkout / "scripts/START-HERE-LINUX.txt", bundle / "START-HERE.txt")
        python_license = Path(sysconfig.get_path("stdlib")) / "LICENSE.txt"
        if not python_license.is_file():
            python_license = Path("/usr/share/doc/python3.12/copyright")
        shutil.copyfile(python_license, bundle / "LICENSE-Python.txt")
        shutil.copyfile("/usr/share/doc/libtcl8.6/copyright", bundle / "LICENSE-Tcl.txt")
        shutil.copyfile(args.tk_license, bundle / "LICENSE-Tk.txt")
        (bundle / "REVISION.txt").write_text(f"{revision}\n", encoding="ascii")

        payload = base / name
        # An onedir bundle contains relative library symlinks. Keep them and the executable bits.
        with tarfile.open(payload, "w:gz", dereference=False) as archive:
            archive.add(bundle, arcname=bundle.name)
        with payload.open("rb") as stream:
            digest = file_digest(stream, "sha256").hexdigest()
        output.mkdir(parents=True)
        shutil.copyfile(payload, output / name)
        (output / (name + ".sha256")).write_text(f"{digest}  {name}\n", encoding="ascii")
    print(f"Built {name} from {revision} in {output}")


if __name__ == "__main__":
    main()
