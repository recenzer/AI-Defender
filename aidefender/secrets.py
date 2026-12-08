"""Detect recognizable secrets without including matched values in reports."""

import re

from .model import Finding

SIGNATURES = (
    ("secret.private-key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("secret.github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("secret.slack-token", re.compile(r"\bxox[baprs]-(?:[A-Za-z0-9]+-){1,}[A-Za-z0-9]{8,}\b")),
)


def scan_secrets(path: str, text: str) -> list[Finding]:
    return [Finding(
        rule, "high", path, line,
        "Content matches a recognizable credential format.",
        "If genuine, revoke or rotate it and remove it from tracked content.",
    ) for line, rule in secret_matches(text)]


def secret_matches(text: str):
    """Yield the rule and position without exposing the matched characters."""
    for line, content in enumerate(text.splitlines(), 1):
        for rule, pattern in SIGNATURES:
            if pattern.search(content):
                yield line, rule
