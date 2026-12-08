"""Report data shared by the independent checks."""

from dataclasses import dataclass

SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str
    remediation: str
