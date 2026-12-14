"""Prepare the pinned OSV executable and public databases outside project scans."""

import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aidefender.osv_databases import ECOSYSTEMS, PROJECT_ECOSYSTEMS, compact_ubuntu, database, transfer
from aidefender.linux_inventory import DISTRIBUTION_DATABASES
from aidefender.tool_files import OSV_FILE


LICENSE = ("LICENSE-OSV-Scanner.txt", 11358,
           "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30")
RELEASE = f"https://github.com/google/osv-scanner/releases/download/v{OSV_FILE.version}/"
LICENSE_URL = f"https://raw.githubusercontent.com/google/osv-scanner/v{OSV_FILE.version}/LICENSE"


def prepare_database(source, output, ecosystem):
    info = database(source, output, ecosystem)
    print(f"{ecosystem}: {info['bytes']} bytes, {info['last_modified']}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--download", action="store_true", help="download the pinned binary and selected public databases")
    mode.add_argument("--from-directory", type=Path, help="copy the pinned binary and verified archived databases")
    mode.add_argument("--refresh-databases", action="store_true", help="refresh only databases in a prepared bundle")
    parser.add_argument("--output", type=Path, default=ROOT / "build" / "tools" / "osv")
    parser.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS)
    parser.add_argument("--linux", action="store_true", help="include Debian, Ubuntu LTS and Alpine databases")
    args = parser.parse_args()
    if sys.platform == "darwin" and not args.refresh_databases:
        parser.error("Use scripts/prepare_macos_tools.py first, then run this script with --refresh-databases.")
    output = args.output.resolve()
    ecosystems = tuple(dict.fromkeys(args.ecosystem)) if args.ecosystem else PROJECT_ECOSYSTEMS
    if args.linux:
        ecosystems = tuple(dict.fromkeys((*ecosystems, *sorted(DISTRIBUTION_DATABASES))))
    if args.refresh_databases:
        binary = "osv-scanner" if sys.platform == "darwin" else OSV_FILE.filename
        if not output.is_dir() or not (output / binary).is_file():
            raise SystemExit("Prepare the OSV directory first.")
        for ecosystem in ecosystems:
            prepare_database(None, output, ecosystem)
        return
    if output.exists():
        raise SystemExit("Use a new output directory or --refresh-databases.")
    output.parent.mkdir(exist_ok=True, parents=True)
    origin = args.from_directory.resolve(strict=True) if args.from_directory else None
    with TemporaryDirectory(prefix="ad-osv-stage-", dir=output.parent) as temp:
        stage = Path(temp) / "osv"
        stage.mkdir()
        transfer(origin / OSV_FILE.filename if origin else None, RELEASE + "osv-scanner_windows_amd64.exe",
                 stage / OSV_FILE.filename, OSV_FILE.size, digest=OSV_FILE.sha256, exact_size=OSV_FILE.size)
        name, size, digest = LICENSE
        transfer(origin / name if origin else None, LICENSE_URL, stage / name, size, digest=digest, exact_size=size)
        for ecosystem in ecosystems:
            prepare_database(origin, stage, ecosystem)
        stage.rename(output)
    print(f"OSV-Scanner {OSV_FILE.version} ready for local scans.")


if __name__ == "__main__":
    main()
