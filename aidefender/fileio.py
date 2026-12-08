"""Bound reads to regular files without following a final link when supported."""

import os
from pathlib import Path
import stat


def is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def read_regular(path: Path, limit: int, expected: os.stat_result | None = None) -> bytes:
    before = path.lstat() if expected is None else expected
    if is_link(before) or not stat.S_ISREG(before.st_mode) or before.st_size > limit:
        raise ValueError("input is not a regular file within the size limit")
    flags = os.O_RDONLY
    for name in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, name, 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if (not stat.S_ISREG(opened.st_mode) or is_link(opened) or opened.st_size > limit
                or not os.path.samestat(before, opened)):
            raise ValueError("input changed while opening")
        data = handle.read(limit + 1)
        if len(data) > limit:
            raise ValueError("input exceeds the size limit")
        return data
