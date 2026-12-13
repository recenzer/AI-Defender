"""Prepare pinned Windows x64 extensions. Only --download permits network access."""

import argparse
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import urllib.request
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aidefender.fileio import read_regular
from aidefender.tool_files import TOOLS


RUFF = (
    "https://files.pythonhosted.org/packages/bf/cf/b7bba7a55c40b09c01cff8fe0da5ba57a60b6033274f5c667ad29214d009/"
    "ruff-0.17.7-py3-none-win_amd64.whl",
    10_498_656, "ce9915aa189ff1155a9c63b3fd65127735e7b1c7029cea164fed28e26088df3a",
)
HADOLINT_LICENSE = (
    "https://raw.githubusercontent.com/hadolint/hadolint/v2.16.1/LICENSE",
    35_141, "589ed823e9a84c56feb95ac58e7cf384626b9cbf4fda2a907bc36e103de1bad2",
)


def verify(data, expected_size, expected_hash):
    if len(data) != expected_size or sha256(data).hexdigest() != expected_hash:
        raise SystemExit("Package size or SHA-256 mismatch. No tools were installed.")
    return data


def package(source, url, size, digest, *, filename=None):
    if source is not None:
        data = read_regular(source / (filename or url.rsplit("/", 1)[-1]), size)
    else:
        request = urllib.request.Request(url, headers={"User-Agent": "AI-Defender-local-build"})
        with urllib.request.urlopen(request, timeout=60) as response:
            if not response.geturl().startswith("https://"):
                raise SystemExit("Expected HTTPS.")
            data = response.read(size + 1)
    return verify(data, size, digest)


def prepare(directory, source):
    ruff = TOOLS["ruff"]
    with zipfile.ZipFile(BytesIO(package(source, *RUFF))) as archive:
        exe = archive.read("ruff-0.17.7.data/scripts/ruff.exe")
        (directory / ruff.filename).write_bytes(verify(exe, ruff.size, ruff.sha256))
        (directory / "LICENSE-Ruff.txt").write_bytes(archive.read("ruff-0.17.7.dist-info/licenses/LICENSE"))

    csp = TOOLS["csp"]
    data = package(source, "https://registry.npmjs.org/csp_evaluator/-/" + csp.filename, csp.size, csp.sha256)
    (directory / csp.filename).write_bytes(data)
    with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as archive:
        (directory / "LICENSE-CSP-Evaluator.txt").write_bytes(archive.extractfile("package/LICENSE").read())

    hadolint = TOOLS["hadolint"]
    binary_url = "https://github.com/hadolint/hadolint/releases/download/v2.16.1/hadolint-windows-x86_64.exe"
    (directory / hadolint.filename).write_bytes(package(source, binary_url, hadolint.size, hadolint.sha256))
    (directory / "LICENSE-Hadolint.txt").write_bytes(
        package(source, *HADOLINT_LICENSE, filename="LICENSE-Hadolint.txt"))
    (directory / "SOURCES.txt").write_text(
        "Independent tools for local use. Review redistribution terms before packaging.\n"
        "Ruff 0.17.7 (MIT) https://github.com/astral-sh/ruff/tree/0.17.7\n"
        "Google CSP Evaluator 1.1.8 (Apache-2.0) https://www.npmjs.com/package/csp_evaluator/v/1.1.8\n"
        "Hadolint 2.16.1 (GPL-3.0) https://github.com/hadolint/hadolint/tree/v2.16.1\n",
        encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--from-directory", type=Path, help="directory with the three reviewed archives/binaries and license")
    source.add_argument("--download", action="store_true", help="fetch the pinned versions over HTTPS")
    parser.add_argument("--output", type=Path, default=ROOT / "build" / "tools", help="a new local directory")
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        raise SystemExit("Choose a new directory. No files replaced.")
    output.parent.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory(prefix="ad-tools-", dir=output.parent) as temp:
        stage = Path(temp) / "verified"
        stage.mkdir()
        prepare(stage, args.from_directory)
        stage.rename(output)
    print(f"Prepared Ruff, Hadolint and Google CSP Evaluator in {output}.")


if __name__ == "__main__":
    main()
