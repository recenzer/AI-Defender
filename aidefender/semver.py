"""Strict SemVer 2.0 precedence and OSV SEMVER range evaluation."""

from __future__ import annotations

import re
from dataclasses import dataclass


_NUMBER = r"(?:0|[1-9][0-9]*)"
_LABELS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_SEMVER = re.compile(
    rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})"
    rf"(?:-({_LABELS}))?(?:\+{_LABELS})?"
)

# The leading tag separates numeric from alphanumeric prerelease identifiers.
# Stable releases have a greater fourth component than every prerelease.
Precedence = tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]
_BELOW_ALL: Precedence = (-1, 0, 0, 0, ())
_EVENTS = {"introduced", "fixed", "last_affected", "limit"}


def precedence(version: object) -> Precedence | None:
    """Return a sortable version key, excluding build metadata."""
    if type(version) is not str or len(version) > 1024:
        return None
    match = _SEMVER.fullmatch(version)
    if match is None:
        return None
    major, minor, patch, prerelease = match.groups()
    identifiers = []
    if prerelease:
        for label in prerelease.split("."):
            if label.isdigit():
                if len(label) > 1 and label[0] == "0":
                    return None
                identifiers.append((0, int(label)))
            else:
                identifiers.append((1, label))
    return int(major), int(minor), int(patch), int(prerelease is None), tuple(identifiers)


@dataclass(frozen=True)
class SemverRange:
    events: tuple[tuple[Precedence, str], ...]
    exclusive_limit: Precedence | None

    def contains(self, version: Precedence) -> bool:
        if self.exclusive_limit is not None and version >= self.exclusive_limit:
            return False
        affected = False
        for boundary, event in self.events:
            if boundary > version:
                break
            if event == "introduced":
                affected = True
            elif event == "fixed" or boundary < version:
                affected = False
        return affected


def compile_events(events: list) -> SemverRange | None:
    """Compile the supported OSV timeline, or return None for malformed data."""
    timeline: set[tuple[Precedence, str]] = set()
    limits: list[Precedence] = []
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
        boundary = _BELOW_ALL if kind == "introduced" and value == "0" else precedence(value)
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

    if "introduced" not in kinds or {"fixed", "last_affected"} <= kinds:
        return None
    if starts & fixes:
        # Sorting by SemVer precedence alone does not resolve opposing events
        # at the same version (including versions differing only by build).
        return None
    # "introduced" sorts before "last_affected" at a shared boundary. That
    # describes an interval containing exactly this version.
    # OSV treats limits as alternatives; the largest finite limit wins.
    limit = max(limits) if limits and not unbounded_limit else None
    return SemverRange(tuple(sorted(timeline)), limit)
