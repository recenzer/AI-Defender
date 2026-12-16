"""Deterministic, bounded, read-only traversal of a local project."""

from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
import os
import stat

from .model import Finding, SEVERITY
from .scan_control import checkpoint
from .inventory import LOCK_LIMIT
from .secrets import scan_secrets, secret_matches
from .fileio import is_link, read_regular
from .deployment import BUILD_FOLDERS, DeploymentAudit, is_archive
from .image_archive import is_image_archive
from .tool_rules import ToolRun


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
    input_gaps: list[Finding] = field(default_factory=list)
    tools: list[ToolRun] = field(default_factory=list)
    code_engines: tuple[str, ...] = ("secrets", "source", "config", "project_risk")

    @property
    def incomplete(self) -> bool:
        return bool(self.errors or self.unread_content or self.unsupported_policies or
                    self.input_gaps or self.import_omitted or not self.scanned or
                    any(tool.status == "incomplete" for tool in self.tools))


def scan_project(root: Path, *, skip_generated: bool = True, osv: bool = False,
                 progress: Callable[[int, int], None] | None = None, extended: bool = False,
                 tool_progress: Callable[[str, int], None] | None = None, local_analyzers: bool = False,
                 remaining_paths: set[str] | None = None) -> Scan:
    from .config import scan_config
    from .project_risk import scan_project_risk
    from .route_review import ProjectRoutes
    from .source import scan_source

    checkpoint()
    if not root.is_dir() or is_link(root.lstat()):
        raise ValueError("scan root must be a local directory, not a link")
    root = root.resolve()
    result = Scan()
    deployment = DeploymentAudit()
    routes = ProjectRoutes()
    direct_build = skip_generated and root.name.casefold() in BUILD_FOLDERS
    batch = None
    if extended:
        from .tool_runner import ProjectTools

        batch = ProjectTools()
    dependencies = None
    if osv:
        from .osv_scanner import Dependencies

        dependencies = Dependencies()
    if local_analyzers:
        from .image_audit import ImageAudit, coalesce_dependencies
        from .workflow_audit import WorkflowAudit, workflow_file

        workflows = WorkflowAudit()
        images = ImageAudit()
    excluded_names = SKIP if skip_generated else set()
    engines = (scan_secrets, partial(scan_source, report_gaps=True, project_routes=routes), scan_config, scan_project_risk)

    def unreadable(_: OSError):
        result.errors += 1

    def record(findings: list[Finding]) -> bool:
        for item in findings:
            if len(result.findings) + len(result.input_gaps) >= MAX_FINDINGS:
                result.errors += 1
                sort_findings(result)
                return False
            if item.rule.startswith("SCAN.INPUT.") or item.rule == "AGENT.CONFIG.UNINSPECTED":
                result.input_gaps.append(item)
                result.unsupported_policies += item.rule == "AGENT.CONFIG.UNINSPECTED"
            else:
                result.findings.append(item)
        return True

    def content_gap(relative, kind):
        result.unread_content += 1
        message, fix = {
            "SIZE": ("This file exceeds the per-file scan limit.", "Review files larger than 1 MiB separately."),
            "ENCODING": ("This text is not UTF-8.", "Review a copy saved as UTF-8."),
        }[kind]
        return record([Finding(f"SCAN.INPUT.{kind}", "medium", relative, 1, message, fix)])

    examined = 0
    total_bytes = 0
    for current, dirs, files in os.walk(root, followlinks=False, onerror=unreadable):
        checkpoint()
        current = Path(current)
        examined += len(dirs) + len(files)
        if examined > MAX_ENTRIES:
            result.errors += 1
            break
        for name in sorted(dirs + files):
            checkpoint()
            if next(secret_matches(name), None) is None:
                continue
            path = (current / name).relative_to(root).as_posix()
            if not record([Finding("secret.credential-in-path", "high", path, 1,
                                   "This file or folder name contains a recognizable credential format.",
                                   "If genuine, revoke or rotate the credential and rename the file or folder.")]):
                return result
        for dirname in sorted(dirs):
            try:
                child = current / dirname
                linked = is_link(child.lstat())
                if direct_build and dirname == ".git" and not linked:
                    deployment.git_directory(child.relative_to(root).as_posix())
                build_output = skip_generated and current == root and dirname.casefold() in BUILD_FOLDERS
                if build_output and not linked:
                    before = deployment.inputs
                    deployment.directory(root, child)
                    result.scanned += deployment.inputs - before
                excluded = build_output or dirname.casefold() in excluded_names or linked
            except OSError:
                result.errors += 1
                excluded = True
            if excluded:
                result.skipped += 1
                dirs.remove(dirname)
        dirs.sort()
        for name in sorted(files):
            checkpoint()
            path = current / name
            relative = path.relative_to(root).as_posix()
            workflow = local_analyzers and workflow_file(relative)
            limit = LOCK_LIMIT if dependencies is not None and dependencies.supported(relative) else MAX_BYTES
            try:
                info = path.lstat()
                if is_link(info) or not stat.S_ISREG(info.st_mode):
                    if dependencies is not None:
                        dependencies.omitted_file(relative)
                    if workflow:
                        workflows.omitted = True
                    if direct_build:
                        deployment.omitted = True
                    result.skipped += 1
                    continue
                if not path.resolve().is_relative_to(root):
                    raise ValueError("Path escaped the scan root")
                if is_archive(path):
                    image = path.suffix.casefold() == ".tar" and (
                        images.add(path, relative, info) if local_analyzers else is_image_archive(path, info)
                    )
                    deployment.archive(path, relative, info, image=image)
                    if remaining_paths is not None:
                        remaining_paths.discard(relative)
                    result.scanned += 1
                    if progress is not None:
                        progress(result.scanned, len(result.findings))
                    continue
                if direct_build:
                    deployment.file(path, relative, info)
                    result.scanned += 1
                    if progress is not None:
                        progress(result.scanned, len(result.findings))
                    continue
                if info.st_size > limit:
                    if dependencies is not None:
                        dependencies.omitted_file(relative)
                    if workflow:
                        workflows.omitted = True
                    if not content_gap(relative, "SIZE"):
                        return result
                    continue
                if total_bytes + info.st_size > MAX_TOTAL_BYTES:
                    result.errors += 1
                    sort_findings(result)
                    return result
                data = read_regular(path, min(limit, MAX_TOTAL_BYTES - total_bytes), info)
                total_bytes += len(data)
            except (OSError, RuntimeError, ValueError):
                if dependencies is not None:
                    dependencies.omitted_file(relative)
                if workflow:
                    workflows.omitted = True
                result.errors += 1
                if not record([Finding("SCAN.INPUT.READ", "medium", relative, 1,
                                       "The file could not be read as a stable project file.",
                                       "Check access and retry with an unchanged copy.")]):
                    return result
                continue
            if data.startswith((b"\xff\xfe", b"\xfe\xff")):
                if dependencies is not None:
                    dependencies.omitted_file(relative)
                if workflow:
                    workflows.omitted = True
                if not content_gap(relative, "ENCODING"):
                    return result
                continue
            if b"\x00" in data:
                if dependencies is not None:
                    dependencies.omitted_file(relative)
                if workflow:
                    workflows.omitted = True
                result.skipped += 1
                continue
            try:
                source = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                if dependencies is not None:
                    dependencies.omitted_file(relative)
                if workflow:
                    workflows.omitted = True
                if not content_gap(relative, "ENCODING"):
                    return result
                continue
            if dependencies is not None:
                dependencies.add(relative, source)
            if len(data) > MAX_BYTES:
                if not content_gap(relative, "SIZE"):
                    return result
                continue
            result.scanned += 1
            if batch is not None:
                batch.add(relative, data.removeprefix(b"\xef\xbb\xbf"))
            if workflow:
                workflows.add(relative, data.removeprefix(b"\xef\xbb\xbf"))
            for engine in engines:
                findings = engine(relative, source)
                if not record(findings):
                    return result
            if remaining_paths is not None:
                remaining_paths.discard(relative)
            if progress is not None:
                progress(result.scanned, len(result.findings))

    checkpoint()
    if not result.scanned and not (result.unread_content or result.errors):
        record([Finding("SCAN.INPUT.INCOMPLETE", "medium", ".", 1,
                        "No supported project files were available for inspection.",
                        "Select a project containing readable UTF-8 files.")])
    if routes.omitted:
        result.errors += 1
    if not record(routes.findings()):
        return result
    if batch is not None:
        for report, findings in batch.analyze(result.findings, tool_progress):
            result.tools.append(report)
            if not record(findings):
                return result
    if dependencies is not None:
        report, findings = dependencies.analyze(tool_progress)
        result.tools.append(report)
        if not record(findings):
            return result
    if local_analyzers:
        report, findings = workflows.analyze(result.findings, tool_progress)
        corroborated = {(item.rule, item.path, item.line) for item in findings if "builtin" in item.sources}
        if corroborated:
            result.findings = [item for item in result.findings
                               if (item.rule, item.path, item.line) not in corroborated]
        result.tools.append(report)
        if not record(findings):
            return result
        report, findings = images.analyze(tool_progress)
        result.tools.append(report)
        if not record(findings):
            return result
        result.findings = coalesce_dependencies(result.findings)
    if deployment.inputs or deployment.omitted:
        if tool_progress:
            tool_progress("deployment", deployment.inputs)
        report, findings = deployment.analyze()
        result.tools.append(report)
        if not record(findings):
            return result
    sort_findings(result)
    return result


def sort_findings(result: Scan):
    result.findings = sorted(set(result.findings), key=lambda f: (
        -SEVERITY[f.severity], f.path, f.line, f.rule, f.message, f.remediation,
    ))
