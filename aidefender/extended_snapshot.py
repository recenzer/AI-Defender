"""Extra observations on an already collected response, SSH configuration or Docker snapshot."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path, PurePosixPath
import re
import tarfile
from tempfile import TemporaryDirectory

from .fileio import read_regular
from .http_checks import check_http_snapshot
from .nuclei_report import HEADERS
from .ssh_snapshot import _read_fields
from .tool_files import TOOLS, ToolError, verified_tool
from .tool_rules import ToolRun, make_finding, rule_ids
from .tool_runner import run_json


SESSION_HINTS = ("PHPSESSID", "sessionid", "connect.sid", "session")
_PACKAGE = Path(__file__).resolve().parent
_RUNNER = (_PACKAGE if (_PACKAGE / "runtime").is_dir() else _PACKAGE.parent) / "runtime" / "csp_review.mjs"


def _csp_rules(node, value):
    tool = TOOLS["csp"]
    archive = read_regular(verified_tool("csp"), tool.size)
    if sha256(archive).hexdigest() != tool.sha256:
        raise ToolError("untrusted")
    if not node or not Path(node).is_absolute():
        raise ToolError("node")
    # Only the verified distribution is unpacked. The response is a text file, never JS.
    with TemporaryDirectory(prefix="ad-csp-") as temp:
        folder = Path(temp).resolve()
        with tarfile.open(fileobj=BytesIO(archive), mode="r:gz") as source:
            for member in source:
                name = PurePosixPath(member.name)
                if (not member.isfile() or name.parts[:2] != ("package", "dist") or name.suffix != ".js"
                        or ".." in name.parts or "\\" in member.name or ":" in member.name
                        or "test" in member.name or "spec" in member.name):
                    continue
                dest = folder.joinpath(*name.parts[1:])
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(source.extractfile(member).read())
        (folder / "package.json").write_text('{"type":"commonjs"}', encoding="utf-8")
        (folder / "policy.txt").write_text(value, encoding="utf-8")
        runner = folder / "csp_review.mjs"
        runner.write_bytes(read_regular(_RUNNER, 32_768))
        data = run_json([node, "--permission", "--allow-fs-read=" + str(folder),
                         "--no-addons", "--no-global-search-paths", runner], folder, timeout=6)
    allowed = rule_ids("CSP-EVALUATOR-")
    if any(not isinstance(key, str) or "CSP-EVALUATOR-" + key not in allowed for key in data):
        raise ToolError("bad_output")
    return ["CSP-EVALUATOR-" + key for key in dict.fromkeys(data)]


def extended_http(snapshot, node):
    """Use a narrow set of session name hints only if the caller did not define their own."""
    original = check_http_snapshot(snapshot)
    hints = snapshot.get("session_cookie_names") or list(SESSION_HINTS)
    findings = original if snapshot.get("session_cookie_names") else check_http_snapshot(
        {**snapshot, "session_cookie_names": hints})
    headers = snapshot["headers"]
    names = {name.lower() for name, value in headers if value.strip()}
    observed = {value.partition("=")[0].strip() for name, value in headers
                if name.lower() == "set-cookie" and "=" in value and value.partition("=")[0].strip() in hints}
    missing = tuple(key for key in HEADERS if key not in names)
    cookie_findings = sum(item.rule.startswith(("HTTP-SESSION-", "HTTP-COOKIE-")) for item in findings)
    reports = [
        ToolRun("header_presence", "completed", len(HEADERS), details=missing),
        ToolRun("session_cookies", "completed" if observed or cookie_findings else "skipped",
                len(observed), cookie_findings,
                reason="" if observed or cookie_findings else "no_session"),
    ]
    policies = [(line, part.strip()) for line, (name, value) in enumerate(headers, 1)
                if name.lower() == "content-security-policy" for part in value.split(",") if part.strip()]
    media = {value.partition(";")[0].strip().lower() for name, value in headers if name.lower() == "content-type"}
    html = (200 <= snapshot["status"] < 300 and snapshot["status"] not in (204, 205)
            and media and media <= {"text/html", "application/xhtml+xml"})
    if not html or not policies:
        reports.append(ToolRun("csp", "skipped", 0, reason="no_csp" if html else "not_html"))
    elif len(policies) != 1:
        # A separate evaluation of each policy could contradict the browser's intersection.
        reports.append(ToolRun("csp", "incomplete", 0, reason="multiple_policies"))
    else:
        line, policy = policies[0]
        try:
            rules = _csp_rules(node, policy)
            findings.extend(make_finding(rule, "http-snapshot", line) for rule in rules)
            reports.append(ToolRun("csp", "completed", 1, len(rules)))
        except ToolError as error:
            reports.append(ToolRun("csp", "incomplete", 0, reason=str(error)))
        except (ValueError, OSError, tarfile.TarError):
            reports.append(ToolRun("csp", "incomplete", 0, reason="failed"))
    return findings, tuple(reports)


def extra_ssh(text):
    selected = frozenset({"logingracetime", "maxauthtries"})
    try:
        fields = _read_fields(text, selected)
    except ValueError:
        fields = {}
    findings = []
    checked = 0
    for key, (line, value) in fields.items():
        if not re.fullmatch(r"[0-9]{1,9}", value):
            continue
        if key == "maxauthtries" and int(value) == 0:
            continue
        checked += 1
        if key == "logingracetime" and int(value) == 0:
            findings.append(make_finding("EXT-SSH-LOGIN-GRACE-UNLIMITED", "ssh-snapshot", line))
        if key == "maxauthtries" and int(value) > 6:
            findings.append(make_finding("EXT-SSH-HIGH-AUTH-TRIES", "ssh-snapshot", line))
    reason = "ssh_fields" if checked != len(selected) else ""
    return findings, (ToolRun("ssh_limits", "incomplete" if reason else "completed", checked, len(findings), reason),)


def extra_docker(data):
    """Use the same ordinal as container_snapshot so the GUI can map back to a safe label."""
    containers = data if isinstance(data, list) else [data]
    if not containers:
        return [], (ToolRun("docker_runtime", "skipped", 0, reason="no_containers"),)
    findings = []
    checked = 0
    for line, item in enumerate(containers, 1):
        host = item.get("HostConfig")
        state = item.get("State")
        if not isinstance(host, dict):
            continue
        logging = host.get("LogConfig")
        driver = logging.get("Type") if isinstance(logging, dict) else None
        health = state.get("Health") if isinstance(state, dict) else None
        status = health.get("Status") if isinstance(health, dict) else None
        memory, oom = host.get("Memory"), host.get("OomKillDisable")
        if driver == "none":
            findings.append(make_finding("EXT-DOCKER-LOGGING-NONE", "container-snapshot", line))
        if status == "unhealthy":
            findings.append(make_finding("EXT-DOCKER-UNHEALTHY", "container-snapshot", line))
        if oom is True and type(memory) is int and memory == 0:
            findings.append(make_finding("EXT-DOCKER-OOM-NO-LIMIT", "container-snapshot", line))
        if (isinstance(state, dict) and (health is None or status in ("starting", "healthy", "unhealthy", "none"))
                and isinstance(driver, str) and driver.strip() and type(memory) is int and memory >= 0
                and "OomKillDisable" in host and (oom is None or type(oom) is bool)):
            checked += 1
    reason = "docker_fields" if checked != len(containers) else ""
    return findings, (ToolRun("docker_runtime", "incomplete" if reason else "completed",
                              checked, len(findings), reason),)
