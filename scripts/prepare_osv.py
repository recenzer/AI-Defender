"""Prepare the pinned OSV executable and public databases outside project scans."""

import argparse
from email.utils import parsedate_to_datetime
from hashlib import file_digest, sha256
import json
import lzma
import re
import tarfile
from pathlib import Path
import stat
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from urllib.request import Request, urlopen
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aidefender.fileio import is_link
from aidefender.inventory import LOCKS
from aidefender.linux_inventory import DISTRIBUTION_DATABASES
from aidefender.tool_files import OSV_FILE


PROJECT_ECOSYSTEMS = tuple(sorted(set(LOCKS.values())))
ECOSYSTEMS = tuple(sorted(set(PROJECT_ECOSYSTEMS) | DISTRIBUTION_DATABASES))
MAX_DB_BYTES = 350_000_000
UBUNTU_MAX_DOWNLOAD = 180_000_000
UBUNTU_URL = "https://security-metadata.canonical.com/osv/"
UBUNTU_RELEASES = {f"Ubuntu:{release}:LTS" for release in ("22.04", "24.04", "26.04")}
LICENSE = ("LICENSE-OSV-Scanner.txt", 11358,
           "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30")
RELEASE = f"https://github.com/google/osv-scanner/releases/download/v{OSV_FILE.version}/"
LICENSE_URL = f"https://raw.githubusercontent.com/google/osv-scanner/v{OSV_FILE.version}/LICENSE"


def transfer(source, url, target, limit, *, digest=None, exact_size=None):
    if source is not None:
        info = source.lstat()
        if not stat.S_ISREG(info.st_mode) or is_link(info):
            raise ValueError(f"{source.name} must be a regular file.")
        input_file = source.open("rb")
    else:
        input_file = urlopen(Request(url, headers={"User-Agent": "AI-Defender-local-build"}), timeout=80)
    size = 0
    checksum = sha256()
    with input_file as stream, target.open("wb") as out:
        if source is None and not stream.geturl().startswith("https://"):
            raise ValueError("Expected HTTPS.")
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                raise ValueError(f"Download or input exceeds the limit for {target.name}.")
            checksum.update(chunk)
            out.write(chunk)
        stamp = stream.headers.get("Last-Modified") if source is None else None
    hex_digest = checksum.hexdigest()
    if not size or (exact_size is not None and size != exact_size) or (digest and hex_digest != digest):
        raise ValueError(f"Unexpected size or checksum for {target.name}.")
    return {"bytes": size, "sha256": hex_digest, "last_modified": stamp}


def compact_ubuntu(source, output):
    """Project Canonical's OSV feed to the supported public LTS release records."""
    count = 0
    fields = ("schema_version", "id", "modified", "published", "withdrawn", "aliases",
              "severity", "database_specific")
    with lzma.open(source, "rb") as stream, tarfile.open(fileobj=stream, mode="r|", bufsize=128 * 1024) as incoming, \
            ZipFile(output, "w", compression=ZIP_DEFLATED, compresslevel=3) as compact:
        remaining = 24 * 1024**3
        seen = set()
        for number, record in enumerate(incoming, 1):
            remaining -= record.size
            if number > 1_000_000 or remaining < 0:
                raise ValueError("Ubuntu archive exceeds the processing budget.")
            if not record.isfile() or not re.search(r"(?:^|/)(?:UBUNTU-)?CVE-[0-9]+-[0-9]+\.json\Z", record.name):
                continue
            basename = Path(record.name).name
            if record.size > 16 * 1024 * 1024 or not re.fullmatch(r"[a-zA-Z0-9._-]+\.json", basename):
                raise ValueError("Unexpected Ubuntu archive member.")
            with incoming.extractfile(record) as stream:
                advisory = json.load(stream)
            affected = [
                {key: entry[key] for key in ("package", "ranges", "versions", "severity") if key in entry}
                for entry in advisory.get("affected", [])
                if entry.get("package", {}).get("ecosystem") in UBUNTU_RELEASES
            ]
            if not affected:
                continue
            if basename in seen:
                raise ValueError("Duplicate Ubuntu archive member.")
            seen.add(basename)
            result = {key: advisory[key] for key in fields if key in advisory}
            result["affected"] = affected
            compact.writestr(basename, json.dumps(result, ensure_ascii=True, separators=(",", ":")))
            count += 1
    if not count or output.stat().st_size > MAX_DB_BYTES:
        raise ValueError(f"Ubuntu LTS projection contains {count} records and {output.stat().st_size} bytes.")


def database(source, out, ecosystem):
    folder = out / "cache" / "osv-scalibr" / ecosystem
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / "all.zip"
    meta = file.with_suffix(".json")
    original = source / file.relative_to(out) if source else None
    original_meta = None
    if original is not None:
        metadata_file = original.with_suffix(".json")
        if metadata_file.stat().st_size > 4096:
            raise ValueError(f"Unexpected metadata for {ecosystem}.")
        original_meta = json.loads(metadata_file.read_text(encoding="utf-8"))
    with NamedTemporaryFile(prefix=".osv-", suffix=".zip", dir=folder, delete=False) as handle:
        scratch = Path(handle.name)
    compact = scratch.with_suffix(".compact")
    license_tmp = scratch.with_suffix(".license")
    try:
        if ecosystem == "Ubuntu" and source is None:
            info = transfer(None, UBUNTU_URL + "osv-all.tar.xz", scratch, UBUNTU_MAX_DOWNLOAD)
            compact_ubuntu(scratch, compact)
            compact.replace(scratch)
            with scratch.open("rb") as stream:
                info["sha256"] = file_digest(stream, "sha256").hexdigest()
            info["bytes"] = scratch.stat().st_size
            info["projection"] = "ubuntu-lts-v2"
        else:
            info = transfer(original, f"https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip",
                            scratch, MAX_DB_BYTES, digest=original_meta["sha256"] if original_meta else None,
                            exact_size=original_meta["bytes"] if original_meta else None)
            if original_meta:
                info["last_modified"] = original_meta["last_modified"]
            if ecosystem == "Ubuntu":
                if original_meta.get("projection") != "ubuntu-lts-v2":
                    raise ValueError("Prepare Canonical's Ubuntu archive with --refresh-databases first.")
                info["projection"] = original_meta["projection"]
        if ecosystem == "Ubuntu":
            prior_license = original.parent / "LICENSE-Canonical.txt" if original else None
            transfer(prior_license, UBUNTU_URL + "LICENSE", license_tmp, 128 * 1024)
            license_tmp.replace(folder / "LICENSE-Canonical.txt")
        parsedate_to_datetime(info["last_modified"])
        with ZipFile(scratch) as db:
            if not any(item.filename.endswith(".json") and not item.is_dir() for item in db.infolist()):
                raise ValueError(f"Invalid OSV archive for {ecosystem}.")
        scratch.replace(file)
        with NamedTemporaryFile(prefix=".osv-", dir=folder, mode="w", encoding="utf-8", delete=False) as handle:
            scratch = Path(handle.name)
            handle.write(json.dumps(info) + "\n")
        scratch.replace(meta)
    finally:
        scratch.unlink(missing_ok=True)
        compact.unlink(missing_ok=True)
        license_tmp.unlink(missing_ok=True)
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
            database(None, output, ecosystem)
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
            database(origin, stage, ecosystem)
        stage.rename(output)
    print(f"OSV-Scanner {OSV_FILE.version} ready for local scans.")


if __name__ == "__main__":
    main()
