"""Evaluate a trusted release plan against a stable artifact and operator evidence."""

from hashlib import sha256
import json
from pathlib import Path
import re
from time import time

from .fileio import is_link, read_regular
from .model import SEVERITY

_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}\Z", re.ASCII)
_PART = re.compile(r"[A-Za-z0-9._-]{1,120}\Z", re.ASCII)
_SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_SNAPSHOTS = {
    "http": (), "kubernetes": (), "terraform": ("TF-PLAN-UNRESOLVED", "TF-PLAN-INCOMPLETE"),
    "ssh": ("SSH-SNAPSHOT-INCOMPLETE",), "ssh-contexts": ("SSH-SNAPSHOT-INCOMPLETE",),
    "windows": ("WINDOWS-SNAPSHOT-INCOMPLETE",),
    "php": ("PHP-SNAPSHOT-COVERAGE-GAP",), "container": ("CONTAINER-SNAPSHOT-INCOMPLETE",),
}
_CAP = 2 * 1024 * 1024


def _id(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _path_parts(value):
    if type(value) is not str or len(value) > 400:
        raise ValueError("unsupported relative input path")
    parts = value.split("/")
    if not all(_PART.fullmatch(part) and not part.endswith(".") for part in parts):
        raise ValueError("unsupported relative input path")
    return parts


def _file(root: Path, relative: str):
    path = root
    for part in _path_parts(relative):
        path /= part
        if is_link(path.lstat()):
            raise ValueError("input must not be a link")
    return path


def _root(path: Path):
    if not path.is_dir() or is_link(path.lstat()):
        raise ValueError("a promotion directory must not be a link")
    return path.resolve(strict=True)


def _validate(plan, scope, revision):
    if (type(plan) is not dict or set(plan) != {"version", "scope", "revision", "checks"} or
            type(plan["version"]) is not int or plan["version"] != 1 or not _id(scope) or
            not _id(plan["scope"]) or scope != plan["scope"] or type(revision) is not int or
            type(plan["revision"]) is not int or not 1 <= revision <= 2**53 - 1 or
            revision != plan["revision"] or type(plan["checks"]) is not list or not 1 <= len(plan["checks"]) <= 12):
        raise ValueError("invalid or mismatched promotion plan")
    ids = set()
    scans = 0
    for check in plan["checks"]:
        if type(check) is not dict or not _id(check.get("id")) or type(check.get("kind")) is not str:
            raise ValueError("invalid promotion check")
        ids.add(check["id"])
        kind = check["kind"]
        if kind == "scan":
            scans += 1
            expected = {"id", "kind", "threshold"}
        elif kind == "policy":
            expected = {"id", "kind", "before", "after"}
            _path_parts(check.get("before"))
            _path_parts(check.get("after"))
        elif kind == "advisories":
            expected = {"id", "kind", "file", "sha256"}
            _path_parts(check.get("file"))
            digest = check.get("sha256")
            if type(digest) is not str or _SHA256.fullmatch(digest) is None:
                raise ValueError("dependency check requires the trusted evidence SHA-256")
        elif kind == "npm-installed":
            from .npm_installed import LOCK_DIGEST

            expected = {"id", "kind", "lock_sha256"}
            digest = check.get("lock_sha256")
            if not isinstance(digest, str) or not LOCK_DIGEST.fullmatch(digest):
                raise ValueError("npm check requires the trusted lock SHA-256")
        elif kind in _SNAPSHOTS:
            expected = {"id", "kind", "threshold", "file"}
            _path_parts(check.get("file"))
            if kind == "ssh-contexts":
                from .ssh_contexts import context_digests
                expected.update({"contexts", "platform"})
                context_digests(check.get("contexts"), check.get("platform"))
        else:
            raise ValueError("unknown promotion check")
        if set(check) != expected or ("threshold" in expected and
                (type(check["threshold"]) is not str or check["threshold"] not in ("low", "medium", "high"))):
            raise ValueError("invalid promotion check fields")
    if len(ids) != len(plan["checks"]) or scans != 1:
        raise ValueError("exactly one artifact scan with unique check identifiers is required")


def _snapshot(kind, path, check):
    if kind == "ssh":
        from .ssh_snapshot import check_ssh_snapshot
        return check_ssh_snapshot(read_regular(path, _CAP).decode("utf-8-sig"))
    from .cli import read_json
    data = read_json(path)
    if kind == "ssh-contexts":
        from .ssh_contexts import check_ssh_contexts
        return check_ssh_contexts(data, check["contexts"], check["platform"])
    if kind == "http":
        from .http_checks import check_http_snapshot
        return check_http_snapshot(data)
    if kind == "kubernetes":
        from .workload_snapshot import check_workload_snapshot
        return check_workload_snapshot(data)
    if kind == "terraform":
        from .terraform_plan import check_terraform_plan
        return check_terraform_plan(data)
    if kind == "windows":
        from .windows_snapshot import check_windows_snapshot
        return check_windows_snapshot(data)
    if kind == "php":
        from .php_snapshot import check_php_snapshot
        return check_php_snapshot(data)
    if kind == "container":
        from .container_snapshot import check_container_snapshot
        return check_container_snapshot(data)
    raise ValueError("unknown snapshot type")


def _count(findings, level):
    return sum(SEVERITY[item.severity] >= SEVERITY[level] for item in findings)


def _evaluate(check, artifact, evidence, npm_cache):
    kind = check["kind"]
    if kind == "scan":
        from .scan import scan_project
        result = scan_project(artifact, skip_generated=False)
        problems = _count(result.findings, check["threshold"])
        if result.incomplete:
            return "incomplete", problems, "artifact_inspection_incomplete"
    elif kind == "policy":
        from .cli import read_json
        from .policy_diff import compare_policies
        diff = compare_policies(read_json(_file(evidence, check["before"])), read_json(_file(artifact, check["after"])))
        problems = len(diff["broadened"])
        if problems:
            return "blocked", problems, "permissions_broadened"
    elif kind == "advisories":
        from .advisories import AdvisoryDataError, query_packages, review_query_snapshot
        from .cli import unique_keys
        from .inventory import collect
        try:
            packages = query_packages(collect(artifact))
        except AdvisoryDataError:
            return "incomplete", 0, "dependency_inputs_incomplete"
        raw = read_regular(_file(evidence, check["file"]), _CAP)
        if sha256(raw).hexdigest() != check["sha256"]:
            return "incomplete", 0, "dependency_evidence_digest_mismatch"
        snapshot = json.loads(raw, object_pairs_hook=unique_keys)
        try:
            problems = review_query_snapshot(snapshot, packages, now=int(time()))
        except AdvisoryDataError:
            return "incomplete", 0, "dependency_coverage_incomplete"
        if problems:
            return "blocked", problems, "dependency_advisory_matched"
    elif kind == "npm-installed":
        from .npm_installed import audit_npm_installed

        if npm_cache is None or not npm_cache.is_absolute():
            return "incomplete", 0, "npm_cache_unavailable"
        cache = _root(npm_cache)
        if cache.is_relative_to(artifact) or artifact.is_relative_to(cache):
            return "incomplete", 0, "npm_cache_not_separate"
        report = audit_npm_installed(artifact, cache, lock_digest=check["lock_sha256"])
        return report["status"], len(report["issues"]), {
            "passed": "passed", "blocked": "npm_package_bytes_differ", "incomplete": "npm_verification_incomplete",
        }[report["status"]]
    else:
        findings = _snapshot(kind, _file(evidence, check["file"]), check)
        problems = _count(findings, check["threshold"])
        if any(finding.rule in _SNAPSHOTS[kind] for finding in findings):
            return "incomplete", problems, "snapshot_incomplete"
    return ("blocked", problems, "threshold_exceeded") if problems else ("passed", 0, "passed")


def evaluate_promotion(plan, artifact: Path, evidence: Path, scope: str, revision: int, *, npm_cache: Path | None = None):
    """Run every selected check; never interpret missing evidence as permission."""
    _validate(plan, scope, revision)
    artifact = _root(artifact)
    evidence = _root(evidence)
    if evidence.is_relative_to(artifact) or artifact.is_relative_to(evidence):
        raise ValueError("artifact and operator evidence must be in separate trees")
    checks = []
    for check in plan["checks"]:
        try:
            status, issues, reason = _evaluate(check, artifact, evidence, npm_cache)
        except (OSError, ValueError, RecursionError, RuntimeError):
            status, issues, reason = "incomplete", 0, "input_unavailable_or_invalid"
        checks.append({"id": check["id"], "kind": check["kind"], "status": status,
                       "issues": issues, "reason": reason})
    statuses = {check["status"] for check in checks}
    status = "incomplete" if "incomplete" in statuses else "blocked" if "blocked" in statuses else "passed"
    return {"scope": scope, "revision": revision, "status": status, "checks": checks}
