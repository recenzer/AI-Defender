"""Detect recognizable secrets without including matched values in reports."""

import re

from .model import Finding


def _token(body: str) -> re.Pattern[str]:
    """Keep exact-format detections out of longer identifiers and tokens."""
    return re.compile(r"(?<![A-Za-z0-9_])(?:" + body + r")(?![A-Za-z0-9_-])")


SIGNATURES = (
    ("secret.private-key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("secret.github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("secret.slack-token", re.compile(r"\bxox[baprs]-(?:[A-Za-z0-9]+-){1,}[A-Za-z0-9]{8,}\b")),
    ("secret.gitlab-token", re.compile(
        r"(?<![A-Za-z0-9_-])glpat-(?:[A-Za-z0-9_-]{27,300}\.(?:[0-9a-z]{2}\.)?[0-9a-z]{9}"
        r"|[A-Za-z0-9_-]{20})(?![A-Za-z0-9_-])"
    )),
    ("secret.npm-token", re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_])")),
    ("secret.stripe-live-key", re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{24,99}(?![A-Za-z0-9_])")),
    ("secret.pypi-token", re.compile(r"(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{85,}(?![A-Za-z0-9_-])")),
    ("secret.docker-pat", re.compile(r"(?<![A-Za-z0-9_])dckr_pat_[A-Za-z0-9_-]{20,128}(?![A-Za-z0-9_-])")),
    ("secret.telegram-bot-token", re.compile(
        r"(?<![A-Za-z0-9_])(?:bot)?[1-9][0-9]{5,11}:[A-Za-z0-9_-]{34,35}(?![A-Za-z0-9_-])"
    )),
    ("secret.sendgrid-key", re.compile(
        r"(?<![A-Za-z0-9_.-])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"
    )),
    ("secret.slack-webhook", re.compile(
        r"(?i:https://hooks\.slack(?:-gov)?\.com)/services/T[A-Z0-9]{8,15}/B[A-Z0-9]{8,15}/[A-Za-z0-9]{24}(?![A-Za-z0-9_-])"
    )),
    ("secret.discord-webhook", re.compile(
        r"(?i:https://(?:(?:canary|ptb)\.)?discord(?:app)?\.com)/api/(?:v[0-9]{1,2}/)?webhooks/"
        r"[0-9]{16,20}/[A-Za-z0-9_-]{50,128}(?![A-Za-z0-9_-])"
    )),
    ("secret.databricks-token", _token(r"dapi[a-f0-9]{32}(?:-[0-9])?")),
    ("secret.digitalocean-token", _token(r"dop_v1_[a-f0-9]{64}")),
    ("secret.doppler-token", _token(r"dp\.pt\.[A-Za-z0-9]{43}")),
    ("secret.dynatrace-token", _token(r"dt0c01\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}")),
    ("secret.easypost-token", _token(r"EZAK[A-Za-z0-9]{54}")),
    ("secret.linear-token", _token(r"lin_api_[A-Za-z0-9]{40}")),
    ("secret.postman-token", _token(r"PMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}")),
    ("secret.prefect-token", _token(r"pnu_[A-Za-z0-9]{36}")),
    ("secret.shippo-live-token", _token(r"shippo_live_[a-fA-F0-9]{40}")),
    ("secret.shopify-admin-token", _token(r"shpat_[a-fA-F0-9]{32}")),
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


def redact_credentials(value: str) -> str:
    """Mask every matched span before exposing a value in a report."""
    spans = sorted(match.span() for _, pattern in SIGNATURES for match in pattern.finditer(value))
    if not spans:
        return value
    output = []
    offset = 0
    for start, stop in spans:
        if start >= offset:
            output.extend((value[offset:start], "[redacted-secret]"))
        offset = max(offset, stop)
    output.append(value[offset:])
    return "".join(output)
