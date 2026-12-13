"""Summarize an existing Nuclei text/JSONL report. No scanner, URLs or templates are executed."""

from collections import Counter
from io import StringIO
import json
from pathlib import Path
import re

from .fileio import read_regular
from .http_checks import check_http_snapshot


MAX_BYTES = 8 * 1024 * 1024
MAX_MATCHES = 20_000
MAX_LINE = 512 * 1024
_LEVELS = ("critical", "high", "medium", "low", "info", "unknown")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_MATCH = re.compile(
    r"^\[([a-z0-9_.:+/-]{1,256})\]\s+\[([a-z0-9_-]{1,32})\]\s+"
    r"\[(critical|high|medium|low|info|unknown)\]\s+(.+)$", re.I | re.ASCII)
_END = re.compile(r"^\[INF\]\s+Scan completed\b.*?\b([0-9]{1,9}) matches? found\b", re.I | re.ASCII)
_TELEGRAM = re.compile(r"^.{1,80}, \[[0-9./-]{6,12} [0-9: ]{4,9}(?:AM|PM)?\]$", re.I | re.ASCII)
_TLS = re.compile(r"""["']tls(10|11|12|13)["']""", re.ASCII)
HEADERS = {
    "cross-origin-opener-policy": "Cross-Origin-Opener-Policy",
    "cross-origin-resource-policy": "Cross-Origin-Resource-Policy",
    "cross-origin-embedder-policy": "Cross-Origin-Embedder-Policy",
    "permissions-policy": "Permissions-Policy",
    "x-permitted-cross-domain-policies": "X-Permitted-Cross-Domain-Policies",
}
_FACTS = {
    "tls-version": "tls", "ssl-issuer": "tls", "ssl-dns-names": "tls",
    "rdap-whois": "domain", "nameserver-fingerprint": "domain", "txt-fingerprint": "domain",
    "dns-waf-detect": "software", "waf-detect": "software", "tech-detect": "software",
    "addeventlistener-detect": "software", "robots-txt": "public_files",
    "robots-txt-endpoint": "public_files", "security-txt": "public_files", "sitemap-detect": "public_files",
}


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def _json_match(record):
    if not isinstance(record, dict) or not isinstance(record.get("info"), dict):
        raise ValueError("Invalid record")
    template = record.get("template-id")
    level = record["info"].get("severity")
    matcher = record.get("matcher-name", "")
    values = record.get("extracted-results", [])
    if (not isinstance(template, str) or not re.fullmatch(r"[a-zA-Z0-9_.:+/-]{1,256}", template)
            or not isinstance(level, str) or level.lower() not in _LEVELS
            or not isinstance(matcher, str) or len(matcher) > 256
            or not isinstance(values, list) or not all(isinstance(item, str) for item in values)):
        raise ValueError("Invalid fields")
    if matcher and ":" not in template:
        template += ":" + matcher
    # Only two known template types consume any extracted data. Never retain the source values.
    payload = json.dumps(values) if template.lower().partition(":")[0] in {"weak-csp-detect", "tls-version"} else ""
    return template.lower(), level.lower(), payload


def _script_inline(payload):
    # A truncated policy or an additional policy may change the result. Require the complete list.
    start = payload.find('["')
    if start < 0 or len(payload) - start > 65_536:
        return False
    try:
        # Pasted Markdown sometimes escapes the colon after an https scheme.
        raw = payload[start:].replace(r"\://", "://").replace(r"\.", ".")
        values = json.loads(raw)
        if not (isinstance(values, list) and 1 <= len(values) <= 8 and
                all(isinstance(value, str) and 0 < len(value) <= 8192 for value in values)):
            return False
        findings = check_http_snapshot({"scheme": "http", "status": 200, "headers": [
            ["Content-Type", "text/html"], *[["Content-Security-Policy", value] for value in values]]})
    except (ValueError, RecursionError):
        return False
    return any(item.rule == "HTTP-HTML-CSP-UNSAFE-INLINE" for item in findings)


def _records(text):
    """Join a split CSP array across chat timestamps without consuming a subsequent record."""
    pending = None
    for number, raw in enumerate(StringIO(text.removeprefix("\ufeff"), newline=None), 1):
        if number > 100_000 or len(raw) > MAX_LINE + 1:
            if pending:
                yield pending
                pending = None
            yield number, raw
            continue
        row = _ANSI.sub("", raw).strip().rstrip("\\").strip()
        if not row or _TELEGRAM.fullmatch(row):
            continue
        if pending:
            line, partial = pending
            if (not row.startswith(("[", "{")) and number - line <= 12
                    and len(partial) + len(row) <= 65_536):
                pending = (line, partial + row)
                if row.endswith('"]'):
                    yield pending
                    pending = None
                continue
            yield pending
            pending = None
        if row.lower().startswith("[weak-csp-detect") and '["' in row and not row.endswith('"]'):
            pending = number, row
        else:
            yield number, row
    if pending:
        yield pending


def summarize(text: str, *, jsonl=False):
    if not isinstance(text, str) or len(text) > MAX_BYTES or len(text.encode("utf-8")) > MAX_BYTES or "\0" in text:
        raise ValueError("Invalid report")
    levels = dict.fromkeys(_LEVELS, 0)
    facts, headers = Counter(), Counter()
    review = {}
    tls_versions = set()
    gaps = []
    matches = malformed = warnings = 0
    announced = None
    finished = False
    is_jsonl = jsonl
    has_console = False
    interactsh = False

    def gap(code, line):
        if len(gaps) < 20:
            gaps.append({"code": code, "line": line})

    for number, row in _records(text):
        if number > 100_000:
            gap("report_limit", number)
            break
        if len(row) > MAX_LINE:
            malformed += 1
            gap("line_too_large", number)
            continue
        if row.startswith("{"):
            if has_console:
                gap("mixed_formats", number)
            is_jsonl = True
            try:
                template, level, payload = _json_match(json.loads(row, object_pairs_hook=_unique))
            except (ValueError, RecursionError):
                malformed += 1
                gap("invalid_json_record", number)
                continue
        elif is_jsonl:
            malformed += 1
            gap("invalid_json_record", number)
            continue
        elif match := _MATCH.fullmatch(row):
            has_console = True
            template, _, level, payload = match.groups()
            template, level = template.lower(), level.lower()
        elif end := _END.match(row):
            has_console = True
            if finished:
                gap("multiple_summaries", number)
            announced = int(end[1])
            finished = True
            continue
        elif row.startswith("[INF]"):
            has_console = True
            if row.lower().startswith("[inf] using interactsh server:"):
                interactsh = True
            if "no results found" in row.lower():
                announced = 0
                finished = True
            continue
        elif row.startswith("[WRN]"):
            warnings += 1
            continue
        elif row.startswith(("[ERR]", "[FTL]", "[FATAL]", "[ERROR]")):
            gap("scanner_error", number)
            continue
        elif row.startswith("["):
            malformed += 1
            gap("invalid_record", number)
            continue
        else:
            # Console banners, line wraps and chat timestamps do not represent findings.
            continue

        if matches >= MAX_MATCHES:
            gap("report_limit", number)
            break
        matches += 1
        levels[level] += 1
        name, _, matcher = template.partition(":")
        if level != "info":
            kind = "external"
        elif name == "weak-csp-detect":
            kind = "script_inline" if _script_inline(payload) else "csp_review"
        elif name == "http-missing-security-headers" and matcher in HEADERS:
            headers[matcher] += 1
            continue
        else:
            facts[_FACTS.get(name, "other")] += 1
            if name == "tls-version":
                for digits in _TLS.findall(payload):
                    tls_versions.add(digits[0] + "." + digits[1])
            continue
        item = review.setdefault((kind, level), {"kind": kind, "severity": level, "count": 0, "lines": []})
        item["count"] += 1
        if len(item["lines"]) < 5:
            item["lines"].append(number)

    if announced is not None and announced != matches:
        gap("count_mismatch", 0)
    if not matches and announced != 0:
        gap("no_records", 0)
    if not finished and not is_jsonl and matches:
        gap("missing_summary", 0)
    return {
        "source": "nuclei", "matches": matches, "announced": announced, "by_severity": levels,
        "review": sorted(review.values(), key=lambda row: _LEVELS.index(row["severity"])),
        "review_count": sum(item["count"] for item in review.values()), "missing_headers": dict(headers),
        "header_count": sum(headers.values()), "facts": dict(facts), "fact_count": sum(facts.values()),
        "tls_versions_observed": sorted(tls_versions), "warnings": warnings, "malformed": malformed,
        "interactsh_mentioned": interactsh,
        "input_gaps": gaps, "incomplete": bool(gaps), "has_completion_summary": finished,
    }


def read_report(path: Path):
    if str(path).startswith(("\\\\", "//")):
        raise ValueError("A local report is required")
    data = read_regular(path, MAX_BYTES)
    # Windows PowerShell 5.1 redirects console output to UTF-16LE by default.
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    return summarize(data.decode(encoding), jsonl=path.suffix.lower() == ".jsonl")


def exit_code(report):
    if report["incomplete"]:
        return 2
    return int(bool(report["by_severity"]["critical"] or report["by_severity"]["high"]))
