"""Match a local package inventory to offline OSV records.

The matching subset follows https://ossf.github.io/osv-schema/. Use canonical OSV
ecosystem identifiers in the inventory, including ecosystem suffixes. PyPI project
names are validated and normalized before matching. Explicit versions are compared
literally. SEMVER ranges use SemVer 2.0 precedence, and PyPI ECOSYSTEM ranges use PEP 440
precedence if the optional packaging library is available. This consumer does
not validate the full OSV schema, check freshness or provenance, or use
advisory descriptions, references, or repository URLs. Other ranges remain
coverage gaps.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import date

from . import python_versions
from .secrets import secret_matches
from .semver import SemverRange, compile_events, precedence


_IDENTIFIER = re.compile(r"[a-zA-Z0-9:_.-]+")
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_SCHEMA_VERSION = re.compile(r"1\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
_UTC_TIMESTAMP = re.compile(
    r"(?P<day>[0-9]{4}-[0-9]{2}-[0-9]{2})T"
    r"(?P<hms>[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.(?P<fraction>[0-9]+))?Z"
)

Package = tuple[str, str, str]
Timestamp = tuple[str, str, str]
OSV_QUERY_SOURCE = "https://api.osv.dev/v1/querybatch"
OSV_QUERY_MAX_AGE = 24 * 60 * 60


class AdvisoryDataError(ValueError):
    """An input field needed to match advisories is missing or invalid."""


@dataclass(frozen=True)
class _Ranges:
    kinds: frozenset[str]
    semver: frozenset[SemverRange]
    pypi: frozenset[python_versions.PythonRange]
    malformed_semver: bool
    malformed_pypi: bool
    missing_pypi_parser: bool


@dataclass(frozen=True)
class _Affected:
    ecosystem: str
    name: str
    versions: frozenset[str]
    ranges: _Ranges


@dataclass(frozen=True)
class _Advisory:
    id: str
    modified: Timestamp
    withdrawn: Timestamp | None
    aliases: frozenset[str]
    affected: frozenset[_Affected]


def _object(value: object, field: str) -> dict:
    if type(value) is not dict:
        raise AdvisoryDataError(f"{field} must be a JSON object")
    return value


def _array(value: object, field: str) -> list:
    if type(value) is not list:
        raise AdvisoryDataError(f"{field} must be a JSON array")
    return value


def _text(value: object, field: str) -> str:
    if (type(value) is not str or not value or len(value) > 1024
            or value != value.strip() or not value.isprintable()):
        raise AdvisoryDataError(f"{field} must be a nonempty printable string")
    return value


def _identifier(value: object, field: str) -> str:
    result = _text(value, field)
    if _IDENTIFIER.fullmatch(result) is None:
        raise AdvisoryDataError(f"{field} must be an OSV identifier")
    return result


def _pypi_name(name: str, field: str) -> str:
    if _PYPI_NAME.fullmatch(name) is None:
        raise AdvisoryDataError(f"{field} must be a valid PyPI project name")
    return re.sub(r"[-_.]+", "-", name).lower()


def _timestamp(value: object, field: str) -> Timestamp:
    message = f"{field} must be an RFC 3339 UTC timestamp ending in Z"
    match = _UTC_TIMESTAMP.fullmatch(_text(value, field))
    if match is None:
        raise AdvisoryDataError(message)
    day, hms, fraction = match.group("day", "hms", "fraction")
    try:
        date.fromisoformat(day)
    except ValueError:
        raise AdvisoryDataError(message) from None
    hour, minute, second = map(int, hms.split(":"))
    if hour > 23 or minute > 59 or second > 60:
        raise AdvisoryDataError(message)
    if second == 60 and (hour, minute) != (23, 59):
        raise AdvisoryDataError(message)
    # Keep sub-microsecond precision. Fractional strings compare in chronological
    # order once equivalent trailing zeroes are removed.
    return day, hms, (fraction or "").rstrip("0")


def _parse_ranges(value: object, field: str, ecosystem: str) -> _Ranges:
    kinds = set()
    semver_ranges = set()
    pypi_ranges = set()
    malformed_semver = False
    malformed_pypi = False
    missing_pypi_parser = False
    for index, item in enumerate(_array(value, field)):
        base = f"{field}[{index}]"
        item = _object(item, base)
        kind = _text(item.get("type"), f"{base}.type")
        events = _array(item.get("events"), f"{base}.events")
        if not events or any(type(event) is not dict or not event for event in events):
            raise AdvisoryDataError(f"{base}.events must contain event objects")
        kinds.add(kind)
        if kind == "SEMVER":
            parsed = compile_events(events)
            if parsed is None:
                malformed_semver = True
            else:
                semver_ranges.add(parsed)
        elif kind == "ECOSYSTEM" and ecosystem == "PyPI":
            if not python_versions.available():
                missing_pypi_parser = True
                continue
            pypi_range = python_versions.compile_events(events)
            if pypi_range is None:
                malformed_pypi = True
            else:
                pypi_ranges.add(pypi_range)
    return _Ranges(
        frozenset(kinds), frozenset(semver_ranges), frozenset(pypi_ranges),
        malformed_semver, malformed_pypi, missing_pypi_parser,
    )


def _parse_affected(value: object, field: str) -> _Affected:
    item = _object(value, field)
    ecosystem = name = ""
    if "package" in item:
        package = _object(item["package"], f"{field}.package")
        ecosystem = _text(package.get("ecosystem"), f"{field}.package.ecosystem")
        name = _text(package.get("name"), f"{field}.package.name")
        if ecosystem == "PyPI" and name != "*":
            name = _pypi_name(name, f"{field}.package.name")
    versions = frozenset(
        _text(version, f"{field}.versions[{index}]")
        for index, version in enumerate(_array(item.get("versions", []), f"{field}.versions"))
    )
    ranges = _parse_ranges(item.get("ranges", []), f"{field}.ranges", ecosystem)
    return _Affected(ecosystem, name, versions, ranges)


def _optional_array(data: dict, key: str, field: str) -> list:
    # OSV's top-level aliases and affected fields may explicitly be null.
    value = data.get(key)
    return [] if value is None else _array(value, f"{field}.{key}")


def _parse_advisory(value: object, field: str) -> _Advisory:
    item = _object(value, field)
    schema = _text(item.get("schema_version", "1.0.0"), f"{field}.schema_version")
    if _SCHEMA_VERSION.fullmatch(schema) is None:
        raise AdvisoryDataError(f"{field}.schema_version must be an OSV 1.x release")
    identifier = _identifier(item.get("id"), f"{field}.id")
    updated = _timestamp(item.get("modified"), f"{field}.modified")
    withdrawn = _timestamp(item["withdrawn"], f"{field}.withdrawn") if "withdrawn" in item else None
    aliases = frozenset(
        _identifier(alias, f"{field}.aliases[{index}]")
        for index, alias in enumerate(_optional_array(item, "aliases", field))
    )
    affected = frozenset(
        _parse_affected(entry, f"{field}.affected[{index}]")
        for index, entry in enumerate(_optional_array(item, "affected", field))
    )
    return _Advisory(identifier, updated, withdrawn, aliases - {identifier}, affected)


def _latest_advisories(advisories: object) -> dict[str, _Advisory]:
    latest: dict[str, _Advisory] = {}
    conflicted = set()
    for index, raw in enumerate(_array(advisories, "advisories")):
        advisory = _parse_advisory(raw, f"advisories[{index}]")
        previous = latest.get(advisory.id)
        if previous is None or advisory.modified > previous.modified:
            latest[advisory.id] = advisory
            conflicted.discard(advisory.id)
        elif advisory.modified == previous.modified and advisory != previous:
            conflicted.add(advisory.id)
    if conflicted:
        raise AdvisoryDataError("advisories contain conflicting data for a latest revision")
    return latest


def _package_identity(item: dict, field: str) -> Package:
    ecosystem = _text(item.get("ecosystem"), f"{field}.ecosystem")
    name = _text(item.get("name"), f"{field}.name")
    version = _text(item.get("version"), f"{field}.version")
    if "*" in (ecosystem, name, version):
        raise AdvisoryDataError(f"{field} must identify an exact package and version")
    if ecosystem == "PyPI":
        name = _pypi_name(name, f"{field}.name")
    return ecosystem, name, version


def _parse_inventory(raw: object) -> set[Package]:
    data = _object(raw, "inventory")
    packages = set()
    for index, entry in enumerate(_array(data.get("packages"), "inventory.packages")):
        base = f"inventory.packages[{index}]"
        packages.add(_package_identity(_object(entry, base), base))
    return packages


def query_packages(inventory: dict) -> set[Package]:
    """Use a complete inventory produced by the local lockfile collector."""
    if not inventory["lockfiles"] or inventory["unsupported_files"] or inventory["omitted_packages"]:
        raise AdvisoryDataError("dependency inventory is incomplete")
    if "npm-shrinkwrap.json" in inventory["lockfiles"]:
        raise AdvisoryDataError("the active npm lockfile cannot be established from shrinkwrap alone")
    packages = _parse_inventory(inventory)
    if not packages:
        raise AdvisoryDataError("dependency inventory has no queryable packages")
    if any(next(secret_matches(value), None) is not None
           for _, name, version in packages for value in (name, version)):
        raise AdvisoryDataError("dependency inventory contains a credential-shaped name or version")
    return packages


def review_query_snapshot(raw: object, packages: set[Package], *, now: int) -> int:
    """Count package/advisory matches in complete trusted OSV query evidence."""
    data = _object(raw, "OSV query snapshot")
    if (set(data) != {"version", "source", "started_at", "queries"} or type(data["version"]) is not int
            or data["version"] != 1 or data["source"] != OSV_QUERY_SOURCE):
        raise AdvisoryDataError("invalid OSV query snapshot fields")
    started_at = data["started_at"]
    if type(started_at) is not int or started_at <= 0 or not 0 <= now - started_at <= OSV_QUERY_MAX_AGE:
        raise AdvisoryDataError("OSV query snapshot time is outside the allowed window")
    queries = _array(data["queries"], "OSV snapshot queries")
    if len(queries) != len(packages) or not packages:
        raise AdvisoryDataError("OSV query snapshot does not match the inventory")
    seen = set()
    revisions: dict[str, Timestamp] = {}
    count = 0
    for query in queries:
        item = _object(query, "OSV snapshot query")
        if set(item) != {"ecosystem", "name", "version", "advisories"}:
            raise AdvisoryDataError("invalid OSV snapshot query fields")
        package = _package_identity(item, "OSV snapshot query")
        if package not in packages or package in seen:
            raise AdvisoryDataError("unknown or repeated OSV snapshot query")
        seen.add(package)
        ids = set()
        for result in _array(item["advisories"], "OSV snapshot advisories"):
            advisory = _object(result, "OSV snapshot advisory")
            if set(advisory) != {"id", "modified"}:
                raise AdvisoryDataError("invalid OSV snapshot advisory fields")
            identifier = _identifier(advisory["id"], "OSV snapshot advisory id")
            revision = _timestamp(advisory["modified"], "OSV snapshot advisory modified")
            if identifier in ids or revisions.setdefault(identifier, revision) != revision:
                raise AdvisoryDataError("repeated or inconsistent OSV snapshot advisory")
            ids.add(identifier)
        count += len(ids)
    return count


def _package_fields(package: Package) -> dict[str, str | None]:
    ecosystem, name, version = package
    return {"ecosystem": ecosystem or None, "name": name or None, "version": version or None}


def match_advisories(inventory: dict, advisories: list) -> dict:
    """Return JSON-compatible matches and coverage gaps without external I/O.

    Only the latest revision per ID is evaluated. Same-ID duplicate hits are
    collapsed, and different advisory IDs are preserved with their aliases.
    OSV wildcard package names match within the exact stated ecosystem. GIT
    pseudo-ecosystem tags are not matched because the inventory lacks repository
    and commit identity. SEMVER ranges use strict SemVer 2.0 precedence with
    no automatic version normalization. PyPI ECOSYSTEM ranges use PEP 440
    precedence with packaging, without guessing order for legacy versions.
    Uninterpretable ranges are reported even if exact versions independently
    match. Empty results cannot establish package safety.
    """
    packages = _parse_inventory(inventory)
    latest = _latest_advisories(advisories)
    by_name: dict[tuple[str, str], list[Package]] = defaultdict(list)
    by_ecosystem: dict[str, list[Package]] = defaultdict(list)
    for package in packages:
        ecosystem, name, _ = package
        by_name[(ecosystem, name)].append(package)
        by_ecosystem[ecosystem].append(package)

    matches = set()
    gaps: dict[tuple[str, Package, str], set[str]] = defaultdict(set)
    withdrawn = 0
    for identifier, advisory in latest.items():
        if advisory.withdrawn is not None:
            withdrawn += 1
            continue
        if not advisory.affected:
            gaps[(identifier, ("", "", ""), "no_affected_entries")]
        for entry in advisory.affected:
            ranges = entry.ranges
            if not entry.ecosystem:
                gaps[(identifier, ("", "", ""), "missing_package_identifier")].update(ranges.kinds)
                continue
            if entry.name == "*":
                candidates = by_ecosystem.get(entry.ecosystem, [])
            else:
                candidates = by_name.get((entry.ecosystem, entry.name), [])
            for package in candidates:
                if entry.ecosystem == "GIT":
                    gaps[(identifier, package, "unsupported_git_inventory")].update(ranges.kinds)
                    continue
                if package[2] in entry.versions:
                    matches.add((identifier, package))
                supported_kinds = {"SEMVER", "ECOSYSTEM"} if entry.ecosystem == "PyPI" else {"SEMVER"}
                unsupported = ranges.kinds - supported_kinds
                if unsupported:
                    gaps[(identifier, package, "unsupported_version_range")].update(unsupported)
                if ranges.malformed_semver:
                    gaps[(identifier, package, "invalid_semver_range")].add("SEMVER")
                if ranges.semver:
                    version_key = precedence(package[2])
                    if version_key is None:
                        gaps[(identifier, package, "unsupported_semver_inventory")].add("SEMVER")
                    elif any(interval.contains(version_key) for interval in ranges.semver):
                        matches.add((identifier, package))
                if ranges.missing_pypi_parser:
                    gaps[(identifier, package, "pypi_version_parser_unavailable")].add("ECOSYSTEM")
                if ranges.malformed_pypi:
                    gaps[(identifier, package, "invalid_pypi_range")].add("ECOSYSTEM")
                if ranges.pypi:
                    python_version = python_versions.parse(package[2])
                    if python_version is None:
                        gaps[(identifier, package, "unsupported_pypi_inventory")].add("ECOSYSTEM")
                    elif any(interval.contains(python_version) for interval in ranges.pypi):
                        matches.add((identifier, package))
                if not ranges.kinds and not entry.versions:
                    gaps[(identifier, package, "no_version_data")]

    return {
        "packages_checked": len(packages),
        "advisories_checked": len(latest) - withdrawn,
        "advisories_withdrawn": withdrawn,
        "matches": [
            {**_package_fields(package), "advisory_id": identifier,
             "aliases": sorted(latest[identifier].aliases)}
            for identifier, package in sorted(matches)
        ],
        "coverage_gaps": [
            {**_package_fields(package), "advisory_id": identifier,
             "reason": reason, "range_types": sorted(kinds)}
            for (identifier, package, reason), kinds in sorted(gaps.items())
        ],
    }
