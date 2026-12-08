"""Import locations and severities from locally produced SARIF reports."""

from hashlib import sha256
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from .model import Finding

LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "low"}
MAX_RESULTS = 20_000


def location(item):
    # Only ordinary root-relative paths are interchangeable across workspaces.
    physical = item.get("physicalLocation", {})
    artifact = physical.get("artifactLocation", {})
    if artifact.get("uriBaseId"):
        return None
    raw = artifact.get("uri", "")
    if not isinstance(raw, str) or not raw or len(raw) > 1024:
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        return None
    parts = urlsplit(raw)
    value = unquote(parts.path)
    if parts.scheme or parts.netloc or parts.query or parts.fragment or any(
        ord(c) < 32 or ord(c) == 127 for c in value
    ) or not value or value.startswith("/") or "\\" in value or ":" in value:
        return None
    if any(part in ("", ".", "..") for part in value.split("/")):
        return None
    line = physical.get("region", {}).get("startLine", 1)
    if type(line) is not int or line < 1:
        return None
    return PurePosixPath(value).as_posix(), line


def from_sarif(report: dict) -> tuple[list[Finding], int]:
    if not isinstance(report, dict) or report.get("version") != "2.1.0":
        raise ValueError("unsupported SARIF version")
    runs = report.get("runs")
    if not isinstance(runs, list):
        raise ValueError("invalid SARIF runs")

    findings = []
    omitted = 0
    seen = 0
    for run in runs:
        if not isinstance(run, dict) or not isinstance(run.get("results", []), list):
            raise ValueError("invalid SARIF results")
        invocations = run.get("invocations", [])
        if not isinstance(invocations, list):
            raise ValueError("invalid SARIF invocations")
        for invocation in invocations:
            if not isinstance(invocation, dict) or invocation.get("executionSuccessful") is not True:
                omitted += 1
        for result in run.get("results", []):
            seen += 1
            if seen > MAX_RESULTS:
                raise ValueError("too many SARIF results")
            try:
                place = location(result["locations"][0])
                level = LEVELS[result.get("level", "warning")]
            except (AttributeError, IndexError, KeyError, TypeError, ValueError):
                place = None
            if place is None:
                omitted += 1
                continue
            rule = result.get("ruleId", "unknown")
            name = (sha256(rule.encode("utf-8", errors="surrogatepass")).hexdigest()[:16]
                    if isinstance(rule, str) else "unknown")
            findings.append(Finding(
                f"sarif.{name}", level, *place, "An external scanner reported a finding.",
                "Review the original report locally for context and remediation.",
            ))
    return findings, omitted
