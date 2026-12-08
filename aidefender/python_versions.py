"""Use the optional PyPA packaging library for PEP 440 version precedence."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from packaging.version import Version


_EVENTS = {"introduced", "fixed", "last_affected", "limit"}


@lru_cache(maxsize=1)
def _load_backend() -> tuple[type[Version], type[ValueError]] | None:
    try:
        from packaging.version import InvalidVersion, Version
    except ImportError:
        return None
    return Version, InvalidVersion


def available() -> bool:
    """Return whether the optional PEP 440 parser is installed and importable."""
    return _load_backend() is not None


def parse(version: object) -> Version | None:
    """Return a sortable version or None, with no legacy-version interpretation."""
    if (type(version) is not str or len(version) > 1024 or not version.isascii()
            or not version.isprintable() or version != version.strip()):
        return None
    backend = _load_backend()
    if backend is None:
        return None
    version_class, invalid = backend
    try:
        return version_class(version)
    except invalid:
        return None


@dataclass(frozen=True)
class PythonRange:
    events: tuple[tuple[Version | None, str], ...]
    exclusive_limit: Version | None

    def contains(self, version: Version) -> bool:
        if self.exclusive_limit is not None and version >= self.exclusive_limit:
            return False
        affected = False
        for boundary, event in self.events:
            if boundary is not None and boundary > version:
                break
            if event == "introduced":
                affected = True
            elif event == "fixed" or (boundary is not None and boundary < version):
                affected = False
        return affected


def compile_events(events: list) -> PythonRange | None:
    """Compile one PyPI ECOSYSTEM timeline using OSV event semantics."""
    timeline: set[tuple[Version | None, str]] = set()
    limits: list[Version] = []
    unbounded_limit = False
    kinds = set()
    starts = set()
    fixes = set()
    for event in events:
        if type(event) is not dict or len(event) != 1:
            return None
        kind, value = next(iter(event.items()))
        if kind not in _EVENTS:
            return None
        kinds.add(kind)
        if kind == "limit" and value == "*":
            unbounded_limit = True
            continue
        if kind == "introduced" and value == "0":
            timeline.add((None, kind))
            continue
        boundary = parse(value)
        if boundary is None:
            return None
        if kind == "limit":
            limits.append(boundary)
            continue
        if kind == "introduced":
            starts.add(boundary)
        if kind == "fixed":
            fixes.add(boundary)
        timeline.add((boundary, kind))

    if "introduced" not in kinds or {"fixed", "last_affected"} <= kinds or starts & fixes:
        return None
    # None denotes OSV's introduced 0 sentinel, below every PEP 440 version.
    ordered = tuple(sorted(timeline, key=lambda event: (event[0] is not None, event[0], event[1])))
    limit = max(limits) if limits and not unbounded_limit else None
    return PythonRange(ordered, limit)
