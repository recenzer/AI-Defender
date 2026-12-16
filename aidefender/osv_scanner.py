"""Check exact, locally observed dependency versions with the offline OSV-Scanner."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import quote

from .fileio import is_link, read_regular
from .inventory import LOCKS, VERSION, decode_lock, package_entries
from .linux_inventory import DISTRIBUTION_DATABASES
from .model import DependencyFinding
from .scan_control import checkpoint
from .secrets import redact_credentials
from .tool_files import ToolError, _digest, analyzer_roots, tools_dir, verified_tool
from .tool_rules import ToolRun
from .tool_runner import run_json
from .ubuntu_osv import compact_response, ubuntu_chunks


_INPUTS = {**LOCKS, "requirements.txt": "PyPI"}
_MANIFESTS = {"package.json": ("package-lock.json", "npm-shrinkwrap.json"), "pyproject.toml": ("uv.lock", "requirements.txt"),
              "composer.json": ("composer.lock",), "Cargo.toml": ("Cargo.lock",)}
_UNSUPPORTED = {"pnpm-lock.yaml", "yarn.lock", "poetry.lock", "Pipfile.lock", "go.sum", "packages.lock.json", "bun.lock"}
_NAME = re.compile(r"(?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)?\Z", re.ASCII)
_PIN = re.compile(r"([a-zA-Z0-9][a-zA-Z0-9._-]*(?:\[[a-zA-Z0-9_,.-]+\])?)\s*==\s*([a-zA-Z0-9][a-zA-Z0-9._+!-]{0,127})\Z", re.ASCII)
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{1,95}\Z", re.ASCII)
_CVE_ID = re.compile(r"(?:(?:UBUNTU|DEBIAN|ALPINE)-)?(CVE-[0-9]{4}-[0-9]+)\Z", re.ASCII)
_LEVEL = {"MODERATE": "medium", "MEDIUM": "medium", "LOW": "low", "HIGH": "high", "CRITICAL": "critical"}
_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_MAX_FILES = 150
_MAX_PACKAGES = 20_000
_FRESH_DAYS = 14
_MAX_DB_BYTES = 350_000_000
_MAX_UBUNTU_MATCHES = 30_000


def prepared():
    return (tools_dir() / "osv").is_dir() or (getattr(sys, "frozen", False) and
            (Path(sys.executable).parent / "OSV-PREVIEW.txt").is_file())


def _names(eco, name):
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def _pins(text):
    for line in text.splitlines():
        # Keep comments and ordinary index package pins. Includes and URL sources are outside this model.
        stripped = re.split(r"\s+#", line, maxsplit=1)[0].strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _PIN.fullmatch(stripped)
        yield (match[1].partition("[")[0], match[2]) if match else (None, None)


def _severity(record, scores, identity):
    data = record.get("database_specific", {})
    if isinstance(data, dict) and isinstance(data.get("severity"), str):
        declared = _LEVEL.get(data["severity"].upper())
    else:
        declared = None
    if isinstance(scores, dict):
        value = scores.get(identity)
        if isinstance(value, (str, int, float)):
            try:
                score = float(value)
                if 0 < score <= 10:
                    computed = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
                    return max((declared or computed, computed), key=_ORDER.__getitem__)
            except (ValueError, OverflowError):
                pass
    return declared


def _aliases(records, groups=None):
    groups = [] if groups is None else groups
    if not isinstance(records, list) or not isinstance(groups, list):
        raise ToolError("bad_output")
    scores = {}
    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get("ids"), list):
            raise ToolError("bad_output")
        for identity in group["ids"]:
            if isinstance(identity, str):
                scores[identity] = group.get("max_severity")
    merged = []
    for record in records:
        if not isinstance(record, dict):
            raise ToolError("bad_output")
        identity = record.get("id")
        aliases = record.get("aliases", [])
        if (not isinstance(identity, str) or not _ID.fullmatch(identity) or not isinstance(aliases, list)
                or len(aliases) > 160 or any(not isinstance(item, str) or not _ID.fullmatch(item) for item in aliases)):
            raise ToolError("bad_output")
        ids = {identity, *aliases}
        mapped = _CVE_ID.fullmatch(identity)
        if mapped:
            ids.add(mapped[1])
        level = _severity(record, scores, identity)
        separate = []
        for prior, rank in merged:
            if prior & ids:
                ids |= prior
                if rank is not None and (level is None or _ORDER[rank] > _ORDER[level]):
                    level = rank
            else:
                separate.append((prior, rank))
        merged = [*separate, (ids, level)]
    return merged


def _without_duplicate_linux_bulletins(records):
    seen = {_CVE_ID.fullmatch(item["id"])[1] for item in records
            if isinstance(item, dict) and isinstance(item.get("id"), str) and _CVE_ID.fullmatch(item["id"])}
    for item in records:
        identity = item.get("id") if isinstance(item, dict) else None
        if isinstance(identity, str) and identity.startswith(("DSA-", "DLA-", "USN-", "LSN-")):
            upstream = item.get("upstream")
            if isinstance(upstream, list) and upstream:
                cves = [_CVE_ID.fullmatch(value) for value in upstream if isinstance(value, str)]
                if len(cves) == len(upstream) and all(match and match[1] in seen for match in cves):
                    continue
        yield item


def _fixed_versions(entries, ids, eco, name):
    fixed = set()
    for entry in entries:
        if entry.get("id") not in ids:
            continue
        affected = entry.get("affected")
        if not isinstance(affected, list):
            continue
        for area in affected:
            package = area.get("package") if isinstance(area, dict) else None
            if not isinstance(package, dict) or package.get("ecosystem") != eco:
                continue
            pkg_name = package.get("name")
            if not isinstance(pkg_name, str) or _names(eco, pkg_name) != name:
                continue
            ranges = area.get("ranges")
            if not isinstance(ranges, list):
                continue
            for scope in ranges:
                if not isinstance(scope, dict) or scope.get("type") not in {"SEMVER", "ECOSYSTEM"}:
                    continue
                events = scope.get("events")
                if not isinstance(events, list):
                    continue
                for event in events:
                    version = event.get("fixed") if isinstance(event, dict) else None
                    if isinstance(version, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9:._+!~=-]{0,127}", version):
                        fixed.add(version)
    return tuple(sorted(fixed)[:6])


def _result(data, packages, context=None):
    if not isinstance(data, dict) or not isinstance(data.get("results", []), list):
        raise ToolError("bad_output")
    reported = set()
    vulnerabilities = defaultdict(list)
    groups = defaultdict(list)
    for result in data.get("results", []):
        if not isinstance(result, dict) or not isinstance(result.get("packages"), list):
            raise ToolError("bad_output")
        for record in result["packages"]:
            metadata = record.get("package") if isinstance(record, dict) else None
            if not isinstance(metadata, dict):
                raise ToolError("bad_output")
            eco, name, version = (metadata.get(key) for key in ("ecosystem", "name", "version"))
            if not all(isinstance(item, str) for item in (eco, name, version)):
                raise ToolError("bad_output")
            key = (eco, _names(eco, name), version)
            if key not in packages:
                raise ToolError("bad_output")
            vulns, aliases = record.get("vulnerabilities", []), record.get("groups", [])
            if not isinstance(vulns, list) or not isinstance(aliases, list):
                raise ToolError("bad_output")
            reported.add(key)
            vulnerabilities[key].extend(vulns)
            groups[key].extend(aliases)
    findings = []
    for key in sorted(reported):
        eco, name, version = key
        locations = sorted(packages[key])
        entries = vulnerabilities[key]
        if eco.partition(":")[0] in DISTRIBUTION_DATABASES:
            entries = list(_without_duplicate_linux_bulletins(entries))
        for ids, severity in _aliases(entries, groups[key]):
            ordered = sorted(ids, key=lambda identifier: (not identifier.startswith("CVE-"), identifier))
            label = ordered[0]
            alternatives = ", ".join(ordered[1:5])
            alias_note = f" Другие идентификаторы — {alternatives}." if alternatives else ""
            severity_note = " Уровень в записи OSV не указан." if severity is None else ""
            shown_name = redact_credentials(name)
            shown_version = redact_credentials(version)
            facts = tuple(sorted((context or {}).get(key, ())))
            safe_locations = tuple(redact_credentials(location) for location in locations)
            evidence_kind = next((kind for kind in ("lock", "container", "host") if kind in facts), None)
            findings.append(DependencyFinding(
                "OSV-" + label, severity or "medium", locations[0], 1,
                f"{shown_name} {shown_version} ({eco}) совпадает с записью {label}.{alias_note}{severity_note}",
                "Проверь запись OSV, обнови пакет до исправленной версии и повтори сканирование.",
                eco, shown_name, shown_version, safe_locations,
                facts, _fixed_versions(entries, ids, eco, name) if facts else (), sources=("osv",),
                evidence_locations=(
                    tuple((evidence_kind, location) for location in safe_locations) if evidence_kind else ()
                ),
            ))
    return findings, len(reported)


def _database(cache, ecosystem, now):
    if not cache.is_absolute() or ".." in cache.parts or cache.drive.startswith("\\\\"):
        raise ValueError("invalid cache path")
    archive = cache / "osv-scalibr" / ecosystem / "all.zip"
    for parent in archive.parents:
        if is_link(parent.lstat()):
            raise ValueError("invalid cache directory")
    info = archive.lstat()
    if not stat.S_ISREG(info.st_mode) or is_link(info) or not 1 <= info.st_size <= _MAX_DB_BYTES:
        raise ValueError("invalid database archive")
    try:
        meta = json.loads(read_regular(archive.with_suffix(".json"), 4096))
    except (OSError, ValueError, TypeError):
        return "unknown", False
    if not isinstance(meta, dict) or meta.get("bytes") != info.st_size:
        raise ValueError("database metadata size mismatch")
    with archive.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("database changed while opening")
        digest = _digest(stream)
    if digest != meta.get("sha256") or archive.lstat().st_mtime_ns != info.st_mtime_ns:
        raise ValueError("database digest mismatch")
    try:
        updated = parsedate_to_datetime(meta["last_modified"]).astimezone(timezone.utc)
        age = now - updated
        if age < timedelta(0):
            raise ValueError("database timestamp is in the future")
        return updated.date().isoformat(), age <= timedelta(days=_FRESH_DAYS)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return "unknown", False


def database_caches():
    configured = os.environ.get("AIDEFENDER_OSV_CACHE")
    if configured:
        return (Path(configured),)
    return tuple(root / "osv" / "cache" for root in analyzer_roots(tools_dir()))


def available_database(family, now):
    fallback = None
    for cache in database_caches():
        checkpoint()
        try:
            date, fresh = _database(cache, family, now)
        except (OSError, ValueError):
            continue
        if fresh:
            return cache, date, fresh
        if date != "unknown" and fallback is None:
            fallback = cache, date, fresh
    return fallback


def _os_package(eco, name, version):
    family, release, *_ = eco.split(":")
    lower = family.lower()
    kind = "apk" if family == "Alpine" else "deb"
    distro = f"{lower}-{release.removeprefix('v')}"
    purl = f"pkg:{kind}/{lower}/{quote(name, safe='')}@{quote(version, safe='')}?distro={distro}"
    return {"type": "library", "name": name, "version": version, "purl": purl}


def _query(exe, cache, packages, *, timeout=80):
    with TemporaryDirectory(prefix="ad-osv-") as directory:
        root = Path(directory).resolve()
        config = root / "osv.toml"
        config.write_bytes(b"")
        command = [exe, "scan", "source", "--offline", "--all-packages", "--format", "json", "--config", str(config)]
        if all(eco.partition(":")[0] in DISTRIBUTION_DATABASES for eco, _, _ in packages):
            # For OS packages the official CycloneDX extractor preserves distro-aware PURLs.
            source = root / "inventory.cdx.json"
            body = {"bomFormat": "CycloneDX", "specVersion": "1.4", "version": 1,
                    "components": [_os_package(*key) for key in sorted(packages)]}
            command += ["--sbom", str(source)]
        else:
            source = root / "inventory.json"
            body = {"results": [{"packages": [{"package": dict(ecosystem=e, name=n, version=v)}
                                              for e, n, v in sorted(packages)]}]}
            command += ["--lockfile", "osv-scanner:" + str(source)]
        source.write_text(json.dumps(body), encoding="utf-8")
        environment = {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(cache)}
        environment.update(GOMEMLIMIT="384MiB", GOMAXPROCS="2")
        return run_json(command, root, allowed=(0, 1, 127, 128), timeout=timeout, object_output=True,
                        return_status=True, max_output=24 * 1024 * 1024,
                        env_extra=environment, max_rss=768 * 1024**2)


def _ubuntu_results(exe, cache, packages):
    source = cache / "osv-scalibr" / "Ubuntu" / "all.zip"
    deadline = monotonic() + 85
    records = []
    total_matches = 0
    reason = ""
    with TemporaryDirectory(prefix="ad-ubuntu-osv-") as directory:
        chunks = ubuntu_chunks(source, Path(directory), packages, deadline)
        for chunk in chunks:
            time_left = deadline - monotonic()
            if time_left <= 0:
                reason = "timeout"
                break
            try:
                response, status = _query(exe, chunk, packages, timeout=min(time_left, 20))
                rows, count = compact_response(response, packages)
                del response
                if status not in (0, 1) or count != len(packages):
                    reason = reason or "osv_result"
                total_matches += sum(len(row["vulnerabilities"]) for row in rows)
                if total_matches > _MAX_UBUNTU_MATCHES:
                    reason = "osv_ubuntu_limit"
                    break
                records.extend(rows)
            except ToolError as error:
                reason = reason or str(error)
        findings, _ = _result({"results": [{"packages": records}]}, packages)
    return findings, 0 if reason else len(packages), reason


class Dependencies:
    """Collect only identities derived from the files already selected by the project scan."""

    def __init__(self):
        self.files = {}
        self.omitted = 0

    def supported(self, path):
        return PurePosixPath(path).name in _INPUTS

    def omitted_file(self, path):
        if self.supported(path):
            self.omitted += 1

    def add(self, path, text):
        name = PurePosixPath(path).name
        if name not in _INPUTS and name not in _MANIFESTS and name not in _UNSUPPORTED:
            return
        if len(self.files) >= _MAX_FILES:
            self.omitted += 1
            return
        self.files[path] = text if name in _INPUTS else ""

    def analyze(self, progress=None):
        packages = defaultdict(set)
        context = defaultdict(set)
        skipped = self.omitted
        files = set(self.files)
        has_lock = any(PurePosixPath(path).name in _INPUTS for path in files)
        directories = defaultdict(set)
        for path in files:
            parts = PurePosixPath(path)
            directories[parts.parent].add(parts.name)
        for path, text in sorted(self.files.items()):
            parts = PurePosixPath(path)
            name = parts.name
            if name in _UNSUPPORTED or (name in _MANIFESTS and not set(_MANIFESTS[name]) & directories[parts.parent]):
                skipped += 1
            if name not in _INPUTS:
                continue
            if name in {"package-lock.json", "npm-shrinkwrap.json"} and {"package-lock.json", "npm-shrinkwrap.json"} <= directories[parts.parent]:
                skipped += 1
                continue
            eco = _INPUTS[name]
            try:
                payload = None if name == "requirements.txt" else decode_lock(name, text)
                entries = _pins(text) if payload is None else package_entries(name, payload)
                if eco == "npm":
                    _npm_context(payload, context)
                for package, version in entries:
                    if (not isinstance(package, str) or len(package) > 256 or not _NAME.fullmatch(package)
                            or not isinstance(version, str) or not VERSION.fullmatch(version)):
                        skipped += 1
                        continue
                    key = (eco, _names(eco, package), version)
                    if len(packages) >= _MAX_PACKAGES and key not in packages:
                        skipped += 1
                        continue
                    packages[key].add(path)
                    context[key].add("lock")
            except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
                skipped += 1
        if not packages:
            reason = "osv_partial" if skipped else "osv_empty" if has_lock else "osv_no_lock"
            return ToolRun("osv", "incomplete" if skipped else "skipped", 0, reason=reason), []
        return analyze_packages(packages, skipped=skipped, progress=progress, context=context)


def _npm_context(payload, context):
    entries = payload.get("packages")
    if not isinstance(entries, dict):
        return
    root = entries.get("")
    if not isinstance(root, dict):
        return
    kinds = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    declared = set()
    for kind in kinds:
        names = root.get(kind)
        if isinstance(names, dict):
            declared.update(names)
    if not any(isinstance(root.get(kind), dict) for kind in kinds):
        return
    for location, entry in entries.items():
        if not isinstance(entry, dict) or not (location.startswith("node_modules/") or "/node_modules/" in location):
            continue
        name = location.rsplit("/node_modules/", 1)[-1].removeprefix("node_modules/")
        version = entry.get("version")
        if _NAME.fullmatch(name) and isinstance(version, str) and entry.get("name", name) == name and not entry.get("link"):
            facts = context[("npm", name, version)]
            facts.add("direct" if name in declared and location == f"node_modules/{name}" else "transitive")
            facts.add("dev" if entry.get("dev") is True else "runtime_candidate")


def analyze_packages(packages, *, skipped=0, progress=None, context=None):
    """Match selected package identities using the common offline database path."""
    if progress:
        progress("osv", len(packages))
    try:
        exe = verified_tool("osv")
    except ToolError as error:
        return ToolRun("osv", "incomplete", 0, reason=str(error)), []
    now = datetime.now(timezone.utc)
    available = {}
    stale = False
    missing = False
    details = []
    catalogues = {}
    for ecosystem in sorted({key[0] for key in packages}):
        family = ecosystem.partition(":")[0]
        if family not in catalogues:
            catalogues[family] = available_database(family, now)
        info = catalogues[family]
        if info is not None:
            cache, date, fresh = info
            available[ecosystem] = cache
            details.append(ecosystem + ": " + date)
            stale |= not fresh
        else:
            details.append(ecosystem + ": missing")
            missing = True
    if not available:
        return ToolRun("osv", "incomplete", 0, reason="osv_database", details=tuple(details)), []
    groups = defaultdict(dict)
    for key, locations in packages.items():
        ecosystem = key[0]
        if ecosystem in available:
            groups[available[ecosystem], ecosystem.startswith("Ubuntu:")][key] = locations
    findings = []
    count = 0
    query_reason = ""
    for (cache, needs_projection), selected in groups.items():
        try:
            if needs_projection:
                matched, scanned, issue = _ubuntu_results(exe, cache, selected)
            else:
                output, status = _query(exe, cache, selected)
                matched, scanned = _result(output, selected, context)
                issue = "osv_result" if status not in (0, 1) or scanned != len(selected) else ""
            findings.extend(matched)
            count += scanned
            query_reason = query_reason or issue
        except (ToolError, OSError, ValueError) as error:
            query_reason = query_reason or (str(error) if isinstance(error, ToolError) else "failed")
    reason = query_reason or ("osv_database" if missing else "osv_stale" if stale else "osv_partial" if skipped else "")
    return ToolRun("osv", "incomplete" if reason else "completed", count, len(findings), reason, tuple(details)), findings
