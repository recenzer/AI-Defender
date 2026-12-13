"""Install reviewed Windows analyzers and an already downloaded Trivy DB from local files."""

import argparse
import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aidefender.fileio import copy_regular, is_link
from aidefender.image_audit import database_date
from aidefender.tool_files import LOCAL_FILES


ARCHIVES = {
    "zizmor": ("zizmor.whl", "1ebbb1111f5d98e6d0a3643afed1d808f880c7b7cbe671b0d08f37a26f0b7b0b"),
    "trivy": ("trivy.zip", "a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb"),
}


def unpack(name, source, destination):
    tool = LOCAL_FILES[name]
    filename, digest = ARCHIVES[name]
    path = source / filename
    if is_link(path.lstat()) or not path.is_file() or path.stat().st_size > 128 * 1024**2:
        raise ValueError(f"Invalid analyzer archive: {filename}")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError(f"Wrong SHA-256 for {filename}")
        stream.seek(0)
        with zipfile.ZipFile(stream) as archive:
            if name == "zizmor":
                exe, = (i for i in archive.infolist() if i.filename.endswith("/scripts/zizmor.exe"))
                license_file, = (i for i in archive.infolist() if i.filename.endswith("/licenses/LICENSE"))
            else:
                exe = archive.getinfo("trivy.exe")
                license_file = archive.getinfo("LICENSE")
            if exe.file_size != tool.size or license_file.file_size > 128 * 1024:
                raise ValueError(f"Wrong member size for {filename}")
            destination.mkdir()
            output = destination / tool.filename
            checksum = hashlib.sha256()
            with archive.open(exe) as infile, output.open("xb") as outfile:
                while data := infile.read(1024 * 1024):
                    checksum.update(data)
                    outfile.write(data)
            if checksum.hexdigest() != tool.sha256:
                raise ValueError(f"Wrong executable SHA-256 for {name}")
            (destination / f"LICENSE-{name}.txt").write_bytes(archive.read(license_file))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="directory containing zizmor.whl, trivy.zip and cache/db")
    parser.add_argument("--output", type=Path, default=ROOT / "build" / "tools", help="tools directory with no prior Trivy or zizmor install")
    args = parser.parse_args()
    source = args.source.absolute()
    out = args.output.absolute()
    cache = source / "cache"
    date = database_date(cache)
    out.mkdir(parents=True, exist_ok=True)
    for name in ARCHIVES:
        if (out / name).exists() or (out / name).is_symlink():
            parser.error(f"{out / name} already exists. Choose a fresh tools directory.")
    with TemporaryDirectory(prefix="ad-prepare-", dir=out) as temp:
        staging = Path(temp)
        for name in ARCHIVES:
            unpack(name, source, staging / name)
        db = staging / "trivy" / "cache" / "db"
        db.mkdir(parents=True)
        for name, limit in (("metadata.json", 8192), ("trivy.db", 8 * 1024**3)):
            file = cache / "db" / name
            copy_regular(file, db / name, limit, file.lstat())
        for name in ARCHIVES:
            (staging / name).rename(out / name)
    print(f"Installed zizmor {LOCAL_FILES['zizmor'].version} and Trivy {LOCAL_FILES['trivy'].version}.")
    print(f"Trivy database date (UTC): {date.date().isoformat()}")


if __name__ == "__main__":
    main()
