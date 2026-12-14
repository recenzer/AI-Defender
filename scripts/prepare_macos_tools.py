"""Prepare hash-pinned macOS project analyzers without running their installers."""
import argparse
from pathlib import Path
import platform
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aidefender.macos_tools import MAC_NAMES
from aidefender.macos_tool_setup import prepare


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
        keys = tuple(dict.fromkeys(args.tool or MAC_NAMES))
        prepare(arch, keys, args.output.resolve(), args.from_directory)
        print(f"Verified {', '.join(keys)} ({arch})", flush=True)
    except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as error:
        raise SystemExit(f"Could not prepare macOS analyzers: {error}") from None


if __name__ == "__main__":
    main()
