"""Prepare hash-pinned macOS project analyzers without running their installers."""
import argparse
from hashlib import sha256
from pathlib import Path
import platform
import shutil
import sys
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aidefender.macos_tools import ASSETS, MAC_NAMES
from aidefender.macos_archive import archive_binary


def copy_checked(source, dest, size, digest):
    check = sha256()
    remaining = size
    with dest.open("xb") as target:
        while remaining:
            block = source.read(min(remaining, 1024 * 1024))
            if not block:
                raise ValueError(f"{dest.name}: unexpected end of file")
            target.write(block)
            check.update(block)
            remaining -= len(block)
        if source.read(1) or (digest and check.hexdigest() != digest):
            raise ValueError(f"{dest.name}: checksum or size mismatch")


def prepare(arch, keys, output, source=None):
    if output.exists():
        raise ValueError("Choose a new output directory.")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="ad-macos-", dir=output.parent) as temp:
        work = Path(temp)
        result = work / "tools"
        result.mkdir()
        for key in keys:
            asset = ASSETS[arch, key]
            filename = asset.url.rsplit("/", 1)[1]
            archive = work / filename
            target_dir = result / key if key in {"osv", "zizmor", "trivy"} else result
            target_dir.mkdir(exist_ok=True)
            dest = target_dir / MAC_NAMES[key]
            if source is not None:
                stream = (source / filename).open("rb")
            else:
                request = Request(asset.url, headers={"User-Agent": "AI-Defender-local-build"})
                stream = urlopen(request, timeout=60)
            with stream:
                if source is None and not stream.geturl().startswith("https://"):
                    raise ValueError("Expected HTTPS.")
                copy_checked(stream, archive, asset.size, asset.sha256)
            if asset.member:
                with archive_binary(archive, asset) as (binary, size):
                    if asset.binary_size is not None and asset.binary_size != size:
                        raise ValueError(f"{filename}: unexpected binary size")
                    copy_checked(binary, dest, size, asset.binary_sha256)
                if asset.binary_sha256 is None:
                    upstream = result / ".macos-assets"
                    upstream.mkdir(exist_ok=True)
                    archive.rename(upstream / filename)
            else:
                archive.rename(dest)
            dest.chmod(0o755)
            print(f"Verified {key} ({arch})", flush=True)
        if output.exists():
            raise ValueError("Choose a new output directory.")
        result.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--download", action="store_true", help="download the pinned public analyzers")
    source.add_argument("--from-directory", type=Path, help="copy checked upstream archives from a local directory")
    parser.add_argument("--output", type=Path, default=ROOT / "build" / "tools")
    parser.add_argument("--tool", action="append", choices=MAC_NAMES, help="prepare this tool only, repeat as needed")
    args = parser.parse_args()
    arch = platform.machine().lower()
    if sys.platform != "darwin" or arch not in {"arm64", "x86_64"}:
        parser.error("Use native Python on Apple Silicon or Intel macOS.")
    try:
        prepare(arch, tuple(dict.fromkeys(args.tool or MAC_NAMES)), args.output.resolve(), args.from_directory)
    except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as error:
        raise SystemExit(f"Could not prepare macOS analyzers: {error}") from None


if __name__ == "__main__":
    main()
