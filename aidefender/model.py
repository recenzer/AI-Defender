"""Report data shared by the independent checks."""

from dataclasses import dataclass, field

SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str
    remediation: str
    sources: tuple[str, ...] = field(default=(), kw_only=True)


@dataclass(frozen=True, slots=True)
class DependencyFinding(Finding):
    ecosystem: str
    package: str
    version: str
    locations: tuple[str, ...] = ()
    context: tuple[str, ...] = ()
    fixed_versions: tuple[str, ...] = ()
    evidence_locations: tuple[tuple[str, str], ...] = field(default=(), kw_only=True)
