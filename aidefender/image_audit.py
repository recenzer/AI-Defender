"""Audit saved container images against an explicitly prepared local Trivy database."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import stat
from struct import Struct
from tempfile import TemporaryDirectory

from .fileio import is_link, open_regular, read_regular
from .image_archive import IMAGE_LIMIT, is_image_archive, stage_archive
from .model import DependencyFinding, SEVERITY
from .secrets import redact_credentials
from .tool_files import ToolError, analyzer_roots, verified_tool
from .tool_rules import ToolRun
from .tool_runner import run_json


MAX_IMAGES = 3
MAX_CANDIDATES = 32
MAX_DATABASE_AGE = 14
_ID = re.compile(r"[A-Z][A-Z0-9._-]{2,95}\Z")
_PACKAGE = re.compile(r"[A-Za-z0-9@._+~:/^!%=-]{1,250}\Z")
_ECOSYSTEMS = {"npm": "npm", "node-pkg": "npm", "yarn": "npm", "pnpm": "npm",
               "pip": "PyPI", "pipenv": "PyPI", "poetry": "PyPI", "python-pkg": "PyPI",
               "gomod": "Go", "gobinary": "Go", "cargo": "crates.io", "composer": "Packagist",
               "bundler": "RubyGems", "gemspec": "RubyGems", "nuget": "NuGet",
               "jar": "Maven", "pom": "Maven"}
_JAVA_ARCHIVES = ("jar", "war", "ear", "par", "sar")

_BOLT_PAGE = Struct("<QHHI")
_BOLT_META = Struct("<IIII6Q")
_BOLT_MAGIC = 0xED0CDAED
_BOLT_META_FLAG = 0x04
_BOLT_PAGE_SIZES = tuple(1 << bits for bits in range(10, 17))
_MAX_DATABASE_BYTES = 8 * 1024**3


def _bolt_metadata(stream, offset):
    stream.seek(offset)
    header = stream.read(_BOLT_PAGE.size + _BOLT_META.size)
    if len(header) != _BOLT_PAGE.size + _BOLT_META.size:
        return None
    page, flag, _, _ = _BOLT_PAGE.unpack_from(header)
    meta = header[_BOLT_PAGE.size:]
    magic, version, page_size, _, root, _, _, page_count, tx, checksum = _BOLT_META.unpack(meta)
    if (magic != _BOLT_MAGIC or version != 2 or page_size not in _BOLT_PAGE_SIZES
            or flag != _BOLT_META_FLAG or page not in (0, 1) or page * page_size != offset or tx % 2 != page):
        return None
    # bbolt protects each metadata page with FNV-1a. Its transaction ID selects the newest valid page.
    digest = 0xCBF29CE484222325
    for byte in meta[:-8]:
        digest = ((digest ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    if checksum == digest:
        return tx, page_size, root, page_count
    return None


def _check_database_header(database, info):
    with open_regular(database, _MAX_DATABASE_BYTES, info) as (stream, opened):
        primary = _bolt_metadata(stream, 0)
        if primary is not None:
            secondary = _bolt_metadata(stream, primary[1])
            candidates = (entry for entry in (primary, secondary) if entry is not None)
        else:
            candidates = (entry for size in _BOLT_PAGE_SIZES
                          if (entry := _bolt_metadata(stream, size)) is not None)
        latest = max(candidates, default=None)
        if latest is None:
            raise ValueError("invalid Trivy database header")
        _, page_size, root, page_count = latest
        if not (page_count >= 4 and 2 <= root < page_count and page_count * page_size <= opened.st_size):
            raise ValueError("truncated Trivy database")


def database_date(cache):
    database = cache / "db" / "trivy.db"
    try:
        if not cache.is_absolute() or cache.drive.startswith("\\\\") or ".." in cache.parts:
            raise ValueError
        if any(is_link(parent.lstat()) for parent in database.parents):
            raise ValueError
        info = database.lstat()
        if is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_DATABASE_BYTES:
            raise ValueError
        _check_database_header(database, info)
        meta = json.loads(read_regular(database.with_name("metadata.json"), 8192))
        if meta["Version"] != 2:
            raise ValueError
        date = datetime.fromisoformat(meta["UpdatedAt"])
        if date.tzinfo is None:
            raise ValueError
        date = date.astimezone(timezone.utc)
        now = datetime.now(timezone.utc)
        if date > now + timedelta(hours=12):
            raise ValueError
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        raise ToolError("trivy_database") from None
    return date


def available_database(executable=None):
    roots = [root / "trivy" / "cache" for root in analyzer_roots()]
    if executable is not None:
        roots.insert(0, executable.parent / "cache")
    fallback = None
    for cache in dict.fromkeys(roots):
        try:
            date = database_date(cache)
        except ToolError:
            continue
        if datetime.now(timezone.utc) - date <= timedelta(days=MAX_DATABASE_AGE):
            return cache, date
        if fallback is None:
            fallback = cache, date
    if fallback is None:
        raise ToolError("trivy_database")
    return fallback


def coalesce_dependencies(findings):
    """Combine the same advisory and exact package version while preserving source locations."""
    output = []
    packages = {}
    for item in findings:
        if not isinstance(item, DependencyFinding) or not item.rule.startswith(("OSV-", "TRIVY-")):
            output.append(item)
            continue
        engine, advisory = item.rule.split("-", 1)
        item = replace(item, sources=tuple(sorted(set(item.sources) | {engine.lower()})))
        if any("[redacted" in value for value in (item.package, item.version)):
            output.append(item)
            continue
        key = (item.ecosystem, item.package, item.version, advisory)
        existing = packages.get(key)
        if existing is None:
            packages[key] = item
            continue
        sources = tuple(sorted(set(existing.sources + item.sources)))
        paths = tuple(sorted(set((existing.locations or (existing.path,)) + (item.locations or (item.path,)))))
        preferred = existing if existing.rule.startswith("OSV-") else item
        remediation = existing.remediation if existing.rule.startswith("TRIVY-") else item.remediation
        packages[key] = replace(preferred, path=paths[0], locations=paths, sources=sources, remediation=remediation,
                                severity=max(existing.severity, item.severity, key=SEVERITY.__getitem__),
                                context=tuple(sorted(set(existing.context + item.context))),
                                evidence_locations=tuple(sorted(set(existing.evidence_locations + item.evidence_locations))),
                                fixed_versions=tuple(sorted(set(existing.fixed_versions + item.fixed_versions)))[:6])
    return output + list(packages.values())


def _results(report, relative):
    findings = []
    if report.get("SchemaVersion") != 2 or report.get("ArtifactType") != "container_image":
        raise ToolError("bad_output")
    try:
        os_info = report["Metadata"].get("OS") or {}
        release = os_info.get("Name") or ""
        family = os_info.get("Family") or ""
        if not isinstance(release, str) or not isinstance(family, str):
            raise ValueError
        rows = report.get("Results", [])
        if not isinstance(rows, list) or len(rows) > 1024:
            raise ValueError
        inspected = False
        for row in rows:
            kind = row["Type"]
            if not isinstance(kind, str) or not _PACKAGE.fullmatch(kind):
                raise ValueError
            eco = _ECOSYSTEMS.get(kind, kind)
            if row["Class"] == "os-pkgs" and kind == family and _PACKAGE.fullmatch(release):
                series = {"debian": release.partition(".")[0], "alpine": ".".join(release.split(".")[:2])}.get(
                    kind, release)
                eco = {"debian": f"Debian:{series}", "ubuntu": f"Ubuntu:{series}:LTS",
                       "alpine": f"Alpine:v{series}"}.get(kind, f"{kind}:{series}")
            # Expanded package lists can be empty in a valid report whose version sources are unsupported.
            inspected |= bool(row.get("Packages"))
            vulnerabilities = row.get("Vulnerabilities") or []
            if not isinstance(vulnerabilities, list):
                raise ValueError
            for vuln in vulnerabilities:
                identity, name, version = (vuln[key] for key in ("VulnerabilityID", "PkgName", "InstalledVersion"))
                if not _ID.fullmatch(identity) or not _PACKAGE.fullmatch(name) or not _PACKAGE.fullmatch(version):
                    raise ValueError
                if eco == "PyPI":
                    name = re.sub(r"[-_.]+", "-", name).lower()
                severity = vuln["Severity"].lower()
                if severity not in SEVERITY:
                    severity = "medium"
                fixed = vuln.get("FixedVersion") or ""
                versions = [value.strip() for value in fixed.split(",")][:3]
                versions = tuple(redact_credentials(value) for value in versions if _PACKAGE.fullmatch(value))
                if versions:
                    fix = "Версии с исправлением по данным Trivy · " + ", ".join(versions) + "."
                else:
                    fix = "Проверь бюллетень. Если исправленной версии нет, обнови базовый образ или замени пакет."
                name, version = redact_credentials(name), redact_credentials(version)
                safe_path = redact_credentials(relative)
                findings.append(DependencyFinding(
                    "TRIVY-" + identity, severity, relative, 1,
                    f"Trivy нашёл {identity} для {name} {version} в сохранённом образе.",
                    redact_credentials(fix), eco, name, version, (safe_path,), ("image",), versions,
                    evidence_locations=(("image", safe_path),),
                ))
        if not inspected:
            return findings, "trivy_no_inventory"
        return findings, "trivy_os_eol" if os_info.get("EOSL") is True else ""
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ToolError("bad_output") from None


class ImageAudit:
    def __init__(self):
        self.items = []
        self.examined = 0
        self.omitted = False

    def add(self, path, relative, info):
        self.examined += 1
        if self.examined > MAX_CANDIDATES:
            self.omitted = True
            return False
        if not is_image_archive(path, info):
            return False
        if len(self.items) >= MAX_IMAGES or info.st_size > IMAGE_LIMIT:
            self.omitted = True
        else:
            self.items.append((path, relative, info))
        return True

    def analyze(self, progress):
        reason = "input_limit" if self.omitted else ""
        if not self.items:
            status = "incomplete" if reason else "skipped"
            return ToolRun("trivy", status, 0, reason=reason or "no_image_archives"), []
        if progress is not None:
            progress("trivy", len(self.items))
        findings = []
        done = 0
        details = ()
        try:
            exe = verified_tool("trivy")
            cache, date = available_database(exe)
            details = (date.date().isoformat(),)
            if datetime.now(timezone.utc) - date > timedelta(days=MAX_DATABASE_AGE):
                reason = "trivy_stale"
            for path, relative, info in self.items:
                try:
                    with TemporaryDirectory(prefix="ad-image-") as temp:
                        scratch = Path(temp)
                        (scratch / "config.yaml").write_bytes(b"{}\n")
                        image = stage_archive(path, info, scratch)
                        command = [
                            exe, "--config", "config.yaml", "--cache-dir", cache, "image",
                            "--input", image, "--scanners", "vuln", "--image-config-scanners=", "--list-all-pkgs",
                            "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--skip-vex-repo-update",
                            "--offline-scan", "--disable-telemetry", "--skip-version-check", "--ignorefile=",
                            "--cache-backend", "memory", "--parallel", "2", "--format", "json",
                        ]
                        options = {"object_output": True, "max_output": 16 * 1024 * 1024,
                                   "env_extra": {"TEMP": temp, "TMP": temp, "TMPDIR": temp}}
                        partial_java = False
                        try:
                            output = run_json(command, scratch, timeout=90, **options)
                        except ToolError as error:
                            if str(error) != "failed" or (cache / "java-db" / "trivy-java.db").is_file():
                                raise
                            # Keep OS and non-Java findings when the optional Java index is unavailable.
                            skip_java = [f"--skip-files=**/*.{extension}" for extension in _JAVA_ARCHIVES]
                            output = run_json([*command, *skip_java], scratch, timeout=60, **options)
                            partial_java = True
                        parsed, gap = _results(output, relative)
                        if partial_java and not gap:
                            gap = "trivy_java_database"
                        reason = gap or reason
                        findings.extend(parsed)
                        done += not gap
                except ToolError as error:
                    reason = "trivy_scan_failed" if str(error) == "failed" else str(error)
                except (OSError, ValueError):
                    reason = "image_format"
        except ToolError as error:
            reason = str(error)
        findings = coalesce_dependencies(findings)
        return ToolRun("trivy", "incomplete" if reason else "completed", done, len(findings), reason, details), findings
