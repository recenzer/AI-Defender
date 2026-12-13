"""Build the source ZIP, wheel and x64 Windows bundle from the same committed tree."""

import argparse
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args], text=True, encoding="utf-8").strip()


def build(checkout, destination, env):
    subprocess.run(
        [sys.executable, "-I", "-B", "-c",
         "import sys; from setuptools.build_meta import build_wheel; build_wheel(sys.argv[1])",
         str(destination)], cwd=checkout, env=env, check=True,
    )
    work = checkout.parent / "windows-build"
    dist = checkout.parent / "windows-dist"
    subprocess.run(
        [sys.executable, "-I", "-B", "-m", "PyInstaller", "--log-level", "WARN",
         "--workpath", str(work), "--distpath", str(dist), str(checkout / "scripts" / "windows.spec")],
        cwd=checkout, env=env, check=True,
    )
    bundle = dist / "AI-Defender"
    for filename in ("LICENSE", "NOTICE"):
        shutil.copyfile(checkout / filename, bundle / filename)
    shutil.copyfile(checkout / "scripts" / "START-HERE.txt", bundle / "START-HERE.txt")
    python = Path(sys.base_prefix)
    shutil.copyfile(python / "LICENSE.txt", bundle / "LICENSE-Python.txt")
    shutil.copyfile(python / "tcl" / "tk8.6" / "license.terms", bundle / "LICENSE-Tk.txt")
    for path in (bundle / "AI-Defender.exe", bundle / "aidefender-cli.exe",
                 bundle / "_internal" / "aidefender" / "runtime" / "snapshot_cli.mjs"):
        if not path.is_file():
            raise SystemExit(f"Missing packaged component: {path.name}")
    return bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="a new, empty release directory")
    args = parser.parse_args()
    if sys.platform != "win32" or platform.machine().lower() not in ("amd64", "x86_64") or sys.maxsize < 2**32:
        raise SystemExit("Use x64 CPython on Windows for this build.")
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("The pinned Windows build environment uses CPython 3.12.")
    if git("status", "--porcelain", "--untracked-files=no"):
        raise SystemExit("Commit changes before producing a release candidate.")
    commit = git("rev-parse", "HEAD")
    version = tomllib.loads(git("show", f"{commit}:pyproject.toml"))["project"]["version"]
    if not version or not all(ch.isascii() and (ch.isalnum() or ch == ".") for ch in version):
        raise SystemExit("Invalid release version")
    output = args.output.resolve()
    if output.exists():
        raise SystemExit("Choose a new directory. Existing files are never replaced.")
    name = f"AI-Defender-{version}"
    with tempfile.TemporaryDirectory(prefix="ad-rc-") as tmp:
        base = Path(tmp)
        stage = base / "artifacts"
        stage.mkdir()
        source = stage / f"{name}-source.zip"
        git("archive", "--format=zip", f"--prefix={name}/", f"--output={source}", commit)
        with zipfile.ZipFile(source) as archive:
            for info in archive.infolist():
                path = Path(info.filename)
                if (path.is_absolute() or ".." in path.parts or path.parts[0] != name
                        or path.suffix.lower() in {".pem", ".key"} or path.name in {".env", "credentials.json"}
                        or "secrets" in path.parts):
                    raise SystemExit("Unsafe file in source archive")
            archive.extractall(base)
        checkout = base / name
        env = dict(os.environ, PYINSTALLER_CONFIG_DIR=str(base / "pyinstaller"),
                   SOURCE_DATE_EPOCH=git("show", "-s", "--format=%ct", commit), PYTHONDONTWRITEBYTECODE="1")
        bundle = build(checkout, stage, env)
        wheel, = stage.glob("*.whl")
        with zipfile.ZipFile(wheel) as archive:
            if "aidefender/runtime/snapshot_cli.mjs" not in archive.namelist():
                raise SystemExit("Wheel is missing its HTTPS collector.")
        windows = stage / f"{name}-windows-x64.zip"
        with zipfile.ZipFile(windows, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for path in sorted(bundle.rglob("*")):
                if path.is_file():
                    archive.write(path, path.relative_to(bundle.parent))
        (stage / "REVISION.txt").write_text(f"{commit}\n", encoding="ascii")
        files = sorted(stage.iterdir())
        checksums = [f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in files]
        (stage / "SHA256SUMS.txt").write_text("".join(checksums), encoding="ascii", newline="\n")
        shutil.copytree(stage, output)
    print(f"Built {name} from {commit} in {output}")


if __name__ == "__main__":
    main()
