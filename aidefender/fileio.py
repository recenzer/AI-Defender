"""Bound reads to regular files without following a final link when supported."""

from contextlib import contextmanager
import os
from pathlib import Path
import stat

from .scan_control import checkpoint


def is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _same_state(expected: os.stat_result, current: os.stat_result, *, same_handle: bool = False) -> bool:
    # Windows path-based and handle-based stat can disagree on what ctime reports.
    compare_ctime = os.name != "nt" or same_handle
    return (os.path.samestat(expected, current)
            and expected.st_size == current.st_size
            and expected.st_mtime_ns == current.st_mtime_ns
            and (not compare_ctime or expected.st_ctime_ns == current.st_ctime_ns))


@contextmanager
def open_regular(path: Path, limit: int, expected: os.stat_result | None = None):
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
                or not _same_state(before, opened)):
            raise ValueError("input changed while opening")
        yield handle, opened
        if not _same_state(opened, os.fstat(handle.fileno()), same_handle=True):
            raise ValueError("input changed while reading")


def read_regular(path: Path, limit: int, expected: os.stat_result | None = None) -> bytes:
    with open_regular(path, limit, expected) as (handle, opened):
        data = handle.read(limit + 1)
        if len(data) > limit or len(data) != opened.st_size:
            raise ValueError("input changed while reading")
    return data


def copy_regular(path: Path, destination: Path, limit: int, expected: os.stat_result):
    with open_regular(path, limit, expected) as (handle, _), destination.open("xb") as target:
        remaining = expected.st_size
        while remaining:
            checkpoint()
            block = handle.read(min(remaining, 1024 * 1024))
            if not block:
                raise ValueError("input changed while copying")
            target.write(block)
            remaining -= len(block)
        if handle.read(1):
            raise ValueError("input changed while copying")
