"""Deterministic, bounded, read-only traversal of a local project."""

from dataclasses import dataclass, field
from pathlib import Path
import os
import stat

from .model import Finding, SEVERITY
from .secrets import scan_secrets
from .fileio import is_link, read_regular


SKIP = {".git", ".hg", ".svn", ".venv", "node_modules", "vendor", "__pycache__",
        "target", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache"}
MAX_BYTES = 1024 * 1024
MAX_ENTRIES = 100_000
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MAX_FINDINGS = 10_000


@dataclass(slots=True)
class Scan:
    findings: list[Finding] = field(default_factory=list)
    scanned: int = 0
    skipped: int = 0
    errors: int = 0
    unread_content: int = 0
    unsupported_policies: int = 0
    imported: int = 0
    import_omitted: int = 0
    code_engines: tuple[str, ...] = ("secrets", "source", "config", "project_risk")


def scan_project(root: Path, *, skip_generated: bool = True) -> Scan:
    from .config import scan_config
    from .project_risk import scan_project_risk
    from .source import scan_source

    if not root.is_dir() or is_link(root.lstat()):
        raise ValueError("scan root must be a local directory, not a link")
    root = root.resolve()
    result = Scan()
    excluded_names = SKIP if skip_generated else set()
    engines = (scan_secrets, scan_source, scan_config, scan_project_risk)

    def unreadable(_: OSError):
        result.errors += 1

    examined = 0
    total_bytes = 0
    for current, dirs, files in os.walk(root, followlinks=False, onerror=unreadable):
        current = Path(current)
        examined += len(dirs) + len(files)
        if examined > MAX_ENTRIES:
            result.errors += 1
            break
        for dirname in sorted(dirs):
            try:
                excluded = dirname.casefold() in excluded_names or is_link((current / dirname).lstat())
            except OSError:
                result.errors += 1
                excluded = True
            if excluded:
                result.skipped += 1
                dirs.remove(dirname)
        dirs.sort()
        for name in sorted(files):
            path = current / name
            try:
                info = path.lstat()
                if is_link(info) or not stat.S_ISREG(info.st_mode):
                    result.skipped += 1
                    continue
                if info.st_size > MAX_BYTES:
                    result.unread_content += 1
                    continue
                if not path.resolve().is_relative_to(root):
                    result.errors += 1
                    continue
                if total_bytes + info.st_size > MAX_TOTAL_BYTES:
                    result.errors += 1
                    sort_findings(result)
                    return result
                data = read_regular(path, min(MAX_BYTES, MAX_TOTAL_BYTES - total_bytes), info)
                total_bytes += len(data)
            except (OSError, RuntimeError, ValueError):
                result.errors += 1
                continue
            if data.startswith((b"\xff\xfe", b"\xfe\xff")):
                result.unread_content += 1
                continue
            if b"\x00" in data:
                result.skipped += 1
                continue
            try:
                source = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                result.unread_content += 1
                continue
            result.scanned += 1
            relative = path.relative_to(root).as_posix()
            for engine in engines:
                findings = engine(relative, source)
                result.unsupported_policies += sum(finding.rule == "AGENT.CONFIG.UNINSPECTED" for finding in findings)
                result.findings.extend(findings)
                if len(result.findings) > MAX_FINDINGS:
                    result.errors += 1
                    del result.findings[MAX_FINDINGS:]
                    sort_findings(result)
                    return result

    sort_findings(result)
    return result


def sort_findings(result: Scan):
    result.findings = sorted(set(result.findings), key=lambda f: (
        -SEVERITY[f.severity], f.path, f.line, f.rule,
    ))
