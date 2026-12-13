"""Assemble the optional offline website analyzers in a new directory. No downloads."""

import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aidefender.fileio import read_regular
from aidefender.tool_files import SITE_FILES


LICENSES = {
    "LICENSE-Nuclei.txt": (1079, "5fa6644d2dd1987a79c06f4af210d2cf8cfc4ee799999029d0f9980c9cf95a2c"),
    "LICENSE-Node.txt": (157606, "148eacf7863ef4329224a29398623077200a27194aa075569faf4a0a85566ca5"),
}


def stage_file(source, destination, name, size, digest):
    data = read_regular(source / name, size)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f"Unexpected size or checksum for {name}.")
    (destination / name).write_bytes(data)
    return data


def prepare(source, output):
    if output.exists():
        raise SystemExit("Use a new site tools directory.")
    output.parent.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory(prefix="ad-site-stage-", dir=output.parent) as tmp:
        target = Path(tmp) / "site"
        target.mkdir()
        for key, entry in SITE_FILES.items():
            data = stage_file(source, target, entry.filename, entry.size, entry.sha256)
            if key in {"mdn", "structured"}:
                with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as pkg:
                    (target / f"LICENSE-{key}.txt").write_bytes(pkg.extractfile("package/LICENSE").read())
        for filename, (size, digest) in LICENSES.items():
            stage_file(source, target, filename, size, digest)
        (target / "SOURCES.txt").write_text(
            "Local testing only. Review all licenses before distribution.\n"
            "Node.js v24.19.0 https://nodejs.org/dist/v24.19.0/\n"
            "Nuclei text matchers v3.11.1 https://pkg.go.dev/github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers\n"
            "The helper is built from tools/sitefacts. Its dependencies are pinned in go.mod and go.sum.\n"
            "MDN HTTP Observatory v1.7.2 https://www.npmjs.com/package/@mdn/mdn-http-observatory/v/1.7.2\n"
            "Structured Headers v2.1.1 https://www.npmjs.com/package/structured-headers/v/2.1.1\n",
            encoding="utf-8")
        target.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-directory", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "build" / "tools" / "site")
    args = parser.parse_args()
    prepare(args.from_directory, args.output.resolve())
    print("Verified site tools prepared.")
