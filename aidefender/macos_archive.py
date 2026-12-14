"""Read the selected binary from a hash-pinned upstream macOS archive."""
from contextlib import contextmanager
from hashlib import file_digest
from pathlib import PurePosixPath
import tarfile
import zipfile

from .fileio import open_regular

MAX_BINARY = 256 * 1024**2


@contextmanager
def archive_binary(archive, asset):
    with open_regular(archive, asset.size) as (source, info):
        if info.st_size != asset.size or file_digest(source, "sha256").hexdigest() != asset.sha256:
            raise ValueError("macOS archive checksum or size mismatch")
        source.seek(0)
        if asset.url.endswith(".whl"):
            with zipfile.ZipFile(source) as bundle:
                selected = [entry for entry in bundle.infolist() if not entry.is_dir()
                            and (entry.filename == asset.member
                                 or ("/scripts/" in entry.filename
                                     and PurePosixPath(entry.filename).name == asset.member))]
                if len(selected) != 1 or not 0 < selected[0].file_size <= MAX_BINARY:
                    raise ValueError("macOS wheel binary is missing or oversized")
                with bundle.open(selected[0]) as binary:
                    yield binary, selected[0].file_size
        else:
            with tarfile.open(fileobj=source, mode="r:gz") as bundle:
                selected = [entry for entry in bundle if entry.name.removeprefix("./") == asset.member]
                if len(selected) != 1 or not selected[0].isfile() or not 0 < selected[0].size <= MAX_BINARY:
                    raise ValueError("macOS archive binary is missing or oversized")
                with bundle.extractfile(selected[0]) as binary:
                    yield binary, selected[0].size
