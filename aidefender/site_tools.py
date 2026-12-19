"""Run selected, local-only checks on a single, previously validated header capture."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import tarfile
from tempfile import TemporaryDirectory
from time import time

from .extended_snapshot import extended_http
from .fileio import read_regular
from .http_checks import check_http_snapshot
from .nuclei_report import HEADERS
from .tool_files import SITE_FILES, ToolError, verified_tool
from .tool_rules import ToolRun, make_finding
from .tool_runner import run_json


_PACKAGE = Path(__file__).resolve().parent
_RUNNER = (_PACKAGE if (_PACKAGE / "runtime").is_dir() else _PACKAGE.parent) / "runtime" / "mdn_review.mjs"
_MDN_FIELDS = ("referrer-policy", "cross-origin-opener-policy", "cross-origin-embedder-policy",
               "cross-origin-resource-policy", "x-content-type-options")
_MDN_SOURCES = ("headers.js", "types.js", "analyzer/utils.js", *("analyzer/tests/" + name + ".js" for name in _MDN_FIELDS))
_PARSER_SOURCES = ("displaystring", "index", "parser", "serializer", "token", "types", "util")
_MDN_OUTPUTS = (
    {"referrer-policy-" + name for name in ("private", "unsafe", "not-implemented", "header-invalid")},
    {"coop-" + name for name in ("not-implemented", "header-invalid", "implemented-with-same-origin",
                                  "implemented-with-same-origin-allow-popups",
                                  "implemented-with-noopener-allow-popups", "implemented-with-unsafe-none")},
    {"coep-" + name for name in ("not-implemented", "header-invalid", "implemented-with-require-corp",
                                  "implemented-with-credentialless", "implemented-with-unsafe-none")},
    {"corp-" + name for name in ("not-implemented", "header-invalid", "implemented-with-same-origin",
                                  "implemented-with-same-site", "implemented-with-cross-origin")},
    {"x-content-type-options-" + name for name in ("header-invalid", "not-implemented", "nosniff")},
)
_MDN_RULES = {
    "referrer-policy-header-invalid": "MDN-REFERRER-POLICY-INVALID",
    "referrer-policy-unsafe": "MDN-REFERRER-POLICY-SHARING",
    "coop-header-invalid": "MDN-COOP-INVALID",
    "coep-header-invalid": "MDN-COEP-INVALID",
    "corp-header-invalid": "MDN-CORP-INVALID",
}
_MDN_EQUIVALENTS = {
    "MDN-REFERRER-POLICY-INVALID": "HTTP-REFERRER-INVALID",
    "MDN-REFERRER-POLICY-SHARING": "HTTP-REFERRER-FULL",
    "MDN-COOP-INVALID": "HTTP-COOP-INVALID",
    "MDN-COEP-INVALID": "HTTP-COEP-INVALID",
    "MDN-CORP-INVALID": "HTTP-CORP-INVALID",
}
PRESENCE = {
    "coop": "cross-origin-opener-policy", "coep": "cross-origin-embedder-policy",
    "corp": "cross-origin-resource-policy", "permissions": "permissions-policy",
    "legacy": "x-permitted-cross-domain-policies",
}
_FACTS = set(PRESENCE) | {"legacy-none", "camera-off", "microphone-off", "geolocation-off", "subdomains",
                         "no-store", "private", "report-only", "prefetch-off"}
_PRESENCE_ONLY = frozenset({PRESENCE["coop"], PRESENCE["coep"], PRESENCE["corp"],
                            "content-security-policy-report-only"})
_POLICY_VALUES = frozenset({"permissions-policy", "x-permitted-cross-domain-policies", "strict-transport-security",
                            "cache-control", "x-dns-prefetch-control"})


def _members(key, root, paths):
    """Copy only expected JS files from a size- and digest-checked npm distribution."""
    package = SITE_FILES[key]
    data = read_regular(verified_tool(key), package.size)
    if sha256(data).hexdigest() != package.sha256:
        raise ToolError("untrusted")
    with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as archive:
        for local in paths:
            entry = archive.getmember("package/" + local)
            if not entry.isfile() or entry.size > 64 * 1024:
                raise ToolError("untrusted")
            dest = root / local
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(archive.extractfile(entry).read())


def _mdn_inputs(headers):
    return [[name.lower(), value] for name, value in headers if name.lower() in _MDN_FIELDS]


def _mdn(headers, node):
    """Use MDN's pure functions. The package's HTTP client and telemetry are not loaded."""
    if not node or not Path(node).is_absolute():
        raise ToolError("node")
    with TemporaryDirectory(prefix="ad-mdn-") as temp:
        root = Path(temp).resolve()
        _members("mdn", root, ["src/" + path for path in _MDN_SOURCES])
        parser = root / "node_modules" / "structured-headers"
        _members("structured", parser, ["dist/" + name + ".js" for name in _PARSER_SOURCES])
        (parser / "package.json").write_text('{"type":"module","exports":"./dist/index.js"}', encoding="utf-8")
        (root / "package.json").write_text('{"type":"module"}', encoding="utf-8")
        (root / "fields.json").write_text(json.dumps(_mdn_inputs(headers)), encoding="utf-8")
        runner = root / "mdn_review.mjs"
        runner.write_bytes(read_regular(_RUNNER, 32_768))
        output = run_json([node, "--permission", "--allow-fs-read=" + str(root),
                           "--no-addons", "--no-global-search-paths", runner], root, timeout=6)
    if len(output) != len(_MDN_FIELDS) or any(
            not isinstance(code, str) or code not in allowed for code, allowed in zip(output, _MDN_OUTPUTS)):
        raise ToolError("bad_output")
    findings = []
    for name, result in zip(_MDN_FIELDS, output):
        if result in _MDN_RULES:
            line = next((i for i, (key, _) in enumerate(headers, 1) if key.lower() == name), 0)
            if not line:
                raise ToolError("bad_output")
            findings.append(make_finding(_MDN_RULES[result], "http-snapshot", line))
    # Missing/invalid nosniff is already diagnosed by the core. Keep a single result.
    return findings, ToolRun("mdn", "completed", len(output), len(findings), details=tuple(output))


def _nuclei_inputs(headers):
    """Make a bounded, destination-free vocabulary. No document, URL, cookie, CSP text or template."""
    values = []
    for name, value in headers:
        name, value = name.lower(), value.strip()
        if not value:
            continue
        if name in _PRESENCE_ONLY:
            values.append([name, "present"])
        elif name in _POLICY_VALUES:
            # Drop quoted allow-lists and unrelated parameters before invoking the matcher.
            if name == "permissions-policy":
                selected = re.findall(r"(?:^|,)\s*((?:geolocation|microphone|camera)\s*=\s*\(\s*\))(?=\s*(?:,|$))",
                                      re.sub(r'"[^"]*"', '"..."', value), flags=re.I | re.ASCII)
                value = ", ".join(selected) or "present"
            elif name == "x-permitted-cross-domain-policies":
                value = "none" if value.lower() == "none" else "present"
            elif name == "strict-transport-security":
                value = "; ".join(field.strip() for field in value.split(";")
                                  if re.fullmatch(r"[a-zA-Z-]+(?:=[0-9]+)?", field.strip()))
            elif name == "cache-control":
                value = ", ".join(field.strip() for field in re.sub(r'"[^"]*"', '""', value).split(",")
                                  if re.fullmatch(r"[a-zA-Z-]+", field.strip()))
            elif value.lower() not in ("on", "off"):
                continue
            if value:
                values.append([name, value])
    return values


def _nuclei(headers):
    fields = _nuclei_inputs(headers)
    body = json.dumps(fields).encode("ascii")
    if len(body) > 65_536:
        raise ToolError("input_limit")
    engine = verified_tool("headerfacts")
    with TemporaryDirectory(prefix="ad-facts-") as temp:
        root = Path(temp).resolve()
        path = root / "fields"
        path.write_bytes(body)
        with path.open("rb") as source:
            output = run_json([engine], root, timeout=6, input_stream=source)
    if (any(not isinstance(code, str) or code not in _FACTS for code in output) or len(output) != len(set(output))):
        raise ToolError("bad_output")
    present = {name.lower() for name, value in headers if name.lower() in HEADERS and value.strip()}
    if {PRESENCE[key] for key in output if key in PRESENCE} != present:
        raise ToolError("bad_output")
    return [], ToolRun("nuclei", "completed", len(fields), details=tuple(output))


def _guard(key, fn, *args):
    try:
        return fn(*args)
    except ToolError as error:
        return [], ToolRun(key, "incomplete", 0, reason=str(error))
    except (OSError, ValueError, KeyError, tarfile.TarError):
        return [], ToolRun(key, "incomplete", 0, reason="failed")


def _transport(data, now):
    if not isinstance(data, dict):
        return [], ToolRun("connection", "incomplete", 0, reason="transport")
    version, expires = data.get("protocol"), data.get("expires")
    if (version not in ("TLSv1.2", "TLSv1.3") or type(expires) is not int or
            not 0 < expires < 32_503_680_000 or expires <= now):
        return [], ToolRun("connection", "incomplete", 0, reason="transport")
    expiry = datetime.fromtimestamp(expires, timezone.utc).strftime("%d.%m.%Y")
    days = int((expires - now) // 86400)
    findings = []
    if expires - now <= 14 * 86400:
        findings.append(make_finding("SITE-TLS-RENEWAL", "http-snapshot", 1))
    return findings, ToolRun("connection", "completed", 1, len(findings), details=(version[4:], expiry, str(days)))


def analyze_response(snapshot, transport, node, *, now=None):
    """Combine results from the very same response, preserving any completed evidence on failure."""
    check_http_snapshot(snapshot)
    # Live web reviews do not impose a complete framing ban.
    page = {**snapshot, "block_embedding": False}
    headers = page["headers"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        mdn = pool.submit(_guard, "mdn", _mdn, headers, node)
        nuclei = pool.submit(_guard, "nuclei", _nuclei, headers)
        findings, observations = extended_http(page, node)
        runs = list(observations)
        for extra, run in (nuclei.result(), mdn.result(), _transport(transport, time() if now is None else now)):
            findings.extend(extra)
            runs.append(run)
    # A standard build can inspect the response without the optional site analyzer pack.
    runs = [replace(run, status="skipped", reason="site_tool_optional")
            if run.name in {"csp", "mdn", "nuclei"} and run.reason in {"missing", "platform"} else run for run in runs]
    # Keep the existing MDN diagnostic when available, with offline rules as fallback.
    covered = {_MDN_EQUIVALENTS.get(item.rule) for item in findings}
    return [item for item in dict.fromkeys(findings) if item.rule not in covered], tuple(runs)
