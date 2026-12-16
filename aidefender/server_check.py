"""Collect a public HTTPS response and read-only snapshots over trusted OpenSSH."""

from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
from shlex import quote
import stat
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic
from urllib.parse import urlsplit
import sys

from .container_snapshot import check_container_snapshot
from .extended_snapshot import SESSION_HINTS, extended_http, extra_docker, extra_ssh
from .fileio import is_link
from .http_checks import check_http_snapshot
from .linux_inventory import (OS_PATHS, OS_RELEASE_LIMIT, PACKAGE_DB_LIMIT, InventoryUnavailable,
                              distribution, identities, single_tar_file)
from .model import Finding
from .osv_scanner import analyze_packages
from .process_env import system_process_env
from .site_tools import analyze_response
from .ssh_snapshot import check_ssh_snapshot
from .tool_files import ToolError, verified_system_site_node, verified_tool
from .tool_rules import ToolRun


_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)
_WEB_PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,511}\Z", re.ASCII)
_SSH_ALIAS = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}\Z", re.ASCII)
_SSH_PORT = re.compile(r"[0-9]{1,5}\Z", re.ASCII)
_SSH_USER = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}\Z", re.ASCII)
_CONTAINER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z", re.ASCII)
_MAX_OUTPUT = 256 * 1024
_MAX_CONTAINERS = 24
_MAX_CVE_CONTAINERS = 8
_CONTAINER_ID = re.compile(r"[a-f0-9]{64}\Z", re.ASCII)
_PACKAGE = Path(__file__).resolve().parent
_RUNTIME = (_PACKAGE if (_PACKAGE / "runtime").is_dir() else _PACKAGE.parent) / "runtime" / "snapshot_cli.mjs"
_SSH_OPTIONS = (
    "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5",
    "-o", "ConnectionAttempts=1", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
    "-o", "PermitLocalCommand=no", "-o", "RemoteCommand=none", "-o", "ControlPath=none",
)
_SSHD_COMMAND = (
    'if [ "$(id -u)" = 0 ]; then /usr/sbin/sshd -T; '
    'else sudo -n /usr/sbin/sshd -T; fi || exit 20'
)
_HOST_FIELDS = ("Privileged", "NetworkMode", "PidMode", "IpcMode", "UTSMode", "UsernsMode", "CapAdd", "SecurityOpt")
_HOST_TEMPLATE = ",".join(f'"{field}":{{{{json .HostConfig.{field}}}}}' for field in _HOST_FIELDS)
_DOCKER_TEMPLATE = (
    '{"Name":{{json .Name}},"Platform":{{json .Platform}},"Config":{"User":{{json .Config.User}}},'
    f'"HostConfig":{{{_HOST_TEMPLATE}}},'
    '"NetworkSettings":{"Ports":{{json .NetworkSettings.Ports}}},"Mounts":['
    '{{range $i, $m := .Mounts}}{{if $i}},{{end}}{"Type":{{json $m.Type}},'
    '"Source":{{json $m.Source}}}{{end}}]}'
)
_DOCKER_COMMAND = (
    "command -v docker >/dev/null 2>&1 || exit 20; "
    "ids=$(docker --host unix:///var/run/docker.sock container ls --quiet --no-trunc) || exit 21; "
    f'set -f; set -- $ids; [ "$#" -le {_MAX_CONTAINERS} ] || exit 22; '
    'printf \'%s\\n\' "$#"; [ "$#" -gt 0 ] || exit 0; '
    'for id do case "$id" in *[!0-9a-f]*) exit 23;; esac; [ "${#id}" -eq 64 ] || exit 23; done; '
    f'docker --host unix:///var/run/docker.sock container inspect --format \'{_DOCKER_TEMPLATE}\' -- "$@" || exit 23'
)

# Project health and resource settings only. Do not copy health output or driver options.
_EXT_DOCKER_COMMAND = _DOCKER_COMMAND.replace(
    _HOST_TEMPLATE, _HOST_TEMPLATE +
    ',"Memory":{{json .HostConfig.Memory}},"OomKillDisable":{{json .HostConfig.OomKillDisable}},'
    '"LogConfig":{"Type":{{json .HostConfig.LogConfig.Type}}}'
).replace(
    '"NetworkSettings":',
    '"State":{"Health":{{if .State.Health}}{"Status":{{json .State.Health.Status}}}{{else}}null{{end}}},'
    '"NetworkSettings":',
)


@dataclass(frozen=True, slots=True)
class ServerTarget:
    web: str | None
    ssh: str
    ssh_port: int | None = None
    identity_file: Path | None = None
    include_docker: bool = True
    include_web: bool = True
    include_ssh: bool = True
    extended: bool = False
    site_tools: bool = False
    check_cve: bool = False


@dataclass(frozen=True, slots=True)
class Check:
    findings: tuple[Finding, ...] = ()
    issue: str | None = None
    containers: int | None = None
    tools: tuple[ToolRun, ...] = ()

    @property
    def incomplete(self):
        return bool(self.issue) or any(t.status == "incomplete" for t in self.tools)


@dataclass(frozen=True, slots=True)
class ServerReport:
    web: Check | None
    ssh: Check | None
    docker: Check | None = None


class _CaptureError(Exception):
    pass


def _ip(value: str) -> bool:
    try:
        ip_address(value)
        return "%" not in value
    except ValueError:
        return False


def _ssh_destination(value: str) -> tuple[str, int | None]:
    user, marker, destination = value.rpartition("@")
    if marker and not _SSH_USER.fullmatch(user):
        raise ValueError("ssh")
    suffix = ""
    if destination.startswith("["):
        destination, close, suffix = destination[1:].partition("]")
        if not close or ":" not in destination or not _ip(destination):
            raise ValueError("ssh")
    elif not _ip(destination):
        destination, separator, raw_port = destination.partition(":")
        if not _SSH_ALIAS.fullmatch(destination):
            raise ValueError("ssh")
        suffix = separator + raw_port
    port = None
    if suffix:
        if not suffix.startswith(":") or not _SSH_PORT.fullmatch(suffix[1:]):
            raise ValueError("ssh")
        port = int(suffix[1:])
        if not 1 <= port <= 65535:
            raise ValueError("ssh")
    return f"{user}{marker}{destination}", port


def parse_target(address: str, ssh_target: str = "") -> ServerTarget:
    address = address.strip()
    if not address or len(address) > 780 or any(c.isspace() or not c.isprintable() or c in "\\?#" for c in address):
        raise ValueError("address")
    web = None
    if _ip(address):
        host = address
    else:
        parts = urlsplit(address if "://" in address else "https://" + address)
        host = (parts.hostname or "").encode("idna").decode("ascii").lower()
        path = parts.path or "/"
        if (parts.scheme != "https" or parts.username is not None or parts.port is not None or
                not host or not _WEB_PATH.fullmatch(path) or path.startswith("//") or
                any(part in (".", "..") for part in path.split("/"))):
            raise ValueError("address")
        labels = host.split(".")
        if not _ip(host) and (len(host) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in labels)):
            raise ValueError("address")
        if not _ip(host) and len(labels) >= 2 and labels[-1] not in {"localhost", "local", "internal", "onion"}:
            web = f"https://{host}{path}"

    ssh, port = _ssh_destination(ssh_target.strip() or host)
    return ServerTarget(web, ssh, port)


def selected_target(address: str, ssh_target: str, *, web: bool, ssh: bool, docker: bool) -> ServerTarget:
    """Validate only the controls used for this run, before starting any collector."""
    if not (web or ssh or docker):
        raise ValueError("selection")
    if not web and ssh_target.strip():
        destination, port = _ssh_destination(ssh_target.strip())
        target = ServerTarget(None, destination, port)
    else:
        target = parse_target(address, ssh_target if ssh or docker else "")
    if web and target.web is None and not (ssh or docker):
        raise ValueError("web_domain")
    return replace(target, web=target.web if web else None, include_web=web, include_ssh=ssh, include_docker=docker)


def validate_identity_file(path: Path) -> None:
    text = str(path)
    if (not path.is_absolute() or ".." in path.parts or path.suffix.lower() == ".pub" or
            "%" in text or "${" in text or any(not char.isprintable() for char in text) or
            (os.name == "nt" and (not re.fullmatch(r"[A-Za-z]:", path.drive) or ":" in text[2:]))):
        raise ValueError("unsupported SSH identity path")
    for parent in reversed(path.parents):
        info = parent.lstat()
        if is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("SSH identity parent is not a regular directory")
    info = path.lstat()
    if is_link(info) or not stat.S_ISREG(info.st_mode):
        raise ValueError("SSH identity is not a regular file")


def _tool(name: str) -> str | None:
    filename = f"{name}.exe" if os.name == "nt" else name
    for location in os.get_exec_path():
        candidate = Path(location) / filename
        if candidate.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _run(args: list[str], timeout: float, *, max_output=None) -> tuple[int, bytes, bytes]:
    max_output = _MAX_OUTPUT if max_output is None else max_output
    deadline = monotonic() + timeout
    env = system_process_env()
    env.pop("NODE_OPTIONS", None)
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env, bufsize=0, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as child:
        output = [bytearray(), bytearray()]

        def capture(pipe, slot, limit):
            try:
                while len(slot) <= limit:
                    chunk = pipe.read(min(32768, limit + 1 - len(slot)))
                    if not chunk:
                        return
                    slot.extend(chunk)
                child.kill()
            except OSError:
                pass

        limits = (max_output, _MAX_OUTPUT)
        readers = [Thread(target=capture, args=(pipe, data, limit), daemon=True)
                   for pipe, data, limit in zip((child.stdout, child.stderr), output, limits)]
        for reader in readers:
            reader.start()
        try:
            child.wait(timeout=max(0, deadline - monotonic()))
        except subprocess.TimeoutExpired as error:
            child.kill()
            raise _CaptureError("timeout") from error
        for reader in readers:
            reader.join(max(0, deadline - monotonic()))
        if any(len(part) > limit for part, limit in zip(output, limits)):
            raise _CaptureError("large_response")
        if any(reader.is_alive() for reader in readers):
            raise _CaptureError("timeout")
        return child.returncode, bytes(output[0]), bytes(output[1])


def _inspect_web(url: str | None, *, extended=False, site=False) -> Check:
    if url is None:
        return Check(issue="web_domain")
    if site:
        try:
            node = str(verified_tool("node"))
        except ToolError as error:
            if sys.platform != "win32" or str(error) != "missing":
                return Check(issue="site_runtime_" + str(error))
            try:
                node = str(verified_system_site_node())
            except ToolError as system_error:
                return Check(issue="site_runtime_" + str(system_error))
    else:
        node = _tool("node")
    if node is None or not _RUNTIME.is_file():
        return Check(issue="web_runner")
    extended = extended or site
    with TemporaryDirectory(prefix="aidefender-server-") as temp:
        directory = Path(temp)
        routes, observation = directory / "routes.json", directory / "observation.json"
        routes.write_text(json.dumps({"version": 1, "denyCidrs": [], "routes": [
            {"id": "site", "url": url, "maxBytes": 4096, "timeoutMs": 5000},
        ]}), encoding="utf-8")
        observation.write_text(json.dumps({"version": 1, "route": "site", "status": 200,
            "media_type": "text/html", "require_hsts": True, "block_embedding": False,
            "session_cookie_names": list(SESSION_HINTS) if extended else [], "require_cookie_fields": False,
        }), encoding="utf-8")
        verb = "read-site" if site else "read-http-extended" if extended else "read-http"
        code, raw, _ = _run([node, str(_RUNTIME), verb, str(routes), str(observation)], 9)
    if code != 0:
        return Check(issue="web_unavailable")
    snapshot = json.loads(raw)
    if site:
        if not isinstance(snapshot, dict) or set(snapshot) != {"capture", "transport"}:
            raise ValueError("Invalid site capture")
        findings, tools = analyze_response(snapshot["capture"], snapshot["transport"], node)
        return Check(tuple(findings), tools=tools)
    if extended:
        findings, tools = extended_http(snapshot, node)
        return Check(tuple(findings), tools=tools)
    return Check(tuple(check_http_snapshot(snapshot)))


def _uses_site_runtime():
    return sys.platform != "linux" or bool(os.environ.get("APPIMAGE"))


def check_site(address: str) -> Check:
    """Check only the supplied public HTTPS page and analyze the captured response locally."""
    url = selected_target(address, "", web=True, ssh=False, docker=False).web
    try:
        return _inspect_web(url, site=_uses_site_runtime())
    except _CaptureError as error:
        return Check(issue=str(error))
    except (OSError, ValueError, RecursionError):
        return Check(issue="invalid_snapshot")


def _remote_issue(stderr: bytes) -> str:
    message = stderr.lower()
    if b"host key verification failed" in message or b"host identification has changed" in message:
        return "ssh_host_key"
    if b"permission denied" in message:
        return "ssh_login"
    return "ssh_connection"


def _remote(target: str, command: str, port: int | None, identity: Path | None, *, max_output=None) -> tuple[int, bytes, str | None]:
    ssh = _tool("ssh")
    if ssh is None:
        return 255, b"", "ssh_client"
    port_args = ["-p", str(port)] if port is not None else []
    identity_args = []
    if identity is not None:
        try:
            validate_identity_file(identity)
        except (OSError, ValueError):
            return 255, b"", "ssh_identity"
        identity_args = ["-o", "IdentitiesOnly=yes", "-i", str(identity)]
    args = [ssh, *_SSH_OPTIONS, *identity_args, *port_args, "--", target, command]
    options = {"max_output": max_output} if max_output is not None else {}
    code, raw, stderr = _run(args, 10, **options)
    return code, raw, _remote_issue(stderr) if code == 255 else None


def _linux_packages(read):
    for path in OS_PATHS:
        raw = read(path, OS_RELEASE_LIMIT)
        if raw is not None:
            distro = distribution(raw)
            break
    else:
        raise InventoryUnavailable("osv_linux_inventory")
    raw = read(distro.database, PACKAGE_DB_LIMIT)
    if raw is None:
        raise InventoryUnavailable("osv_linux_inventory")
    return identities(raw, distro)


def _host_package_results(target, port, identity):
    # The only bytes requested are the release record and the selected package database.
    def read(path, limit):
        filename = quote(path)
        command = f'if [ -f {filename} ] && [ ! -L {filename} ]; then LC_ALL=C cat -- {filename}; else exit 20; fi'
        code, raw, _ = _remote(target, command, port, identity, max_output=limit)
        return raw if code == 0 else None

    try:
        packages, omitted = _linux_packages(read)
    except InventoryUnavailable as error:
        return [], (ToolRun("osv", "incomplete", 0, reason=str(error)),)
    except (_CaptureError, OSError, UnicodeError):
        return [], (ToolRun("osv", "incomplete", 0, reason="osv_linux_inventory"),)
    run, matches = analyze_packages({key: {"Пакеты ОС по SSH"} for key in packages}, skipped=omitted,
                                    context={key: {"host"} for key in packages})
    return matches, (run,)


def _container_label(data, position):
    name = data.get("Name")
    value = name.removeprefix("/") if isinstance(name, str) else ""
    return value if _CONTAINER_NAME.fullmatch(value) else f"#{position}"


def _container_packages(target, port, identity, data):
    container = data.get("Id")
    if data.get("Platform") != "linux" or not isinstance(container, str) or not _CONTAINER_ID.fullmatch(container):
        raise InventoryUnavailable("osv_linux_inventory")

    def read(path, limit):
        source = quote(f"{container}:{path}")
        command = f"docker --host unix:///var/run/docker.sock container cp -- {source} -"
        code, raw, _ = _remote(target, command, port, identity, max_output=limit + 64 * 1024)
        if code:
            return None
        try:
            return single_tar_file(raw, path, limit)
        except InventoryUnavailable:
            if path in OS_PATHS:
                return None  # The release file may be a symlink.
            raise

    return _linux_packages(read)


def _docker_package_results(target, port, identity, containers):
    packages = defaultdict(set)
    notes = []
    omitted = max(0, len(containers) - _MAX_CVE_CONTAINERS)
    if omitted:
        notes.append(f"Лимит этой проверки — {_MAX_CVE_CONTAINERS} контейнеров. Пропущено {omitted}.")
    checked = 0
    with ThreadPoolExecutor(max_workers=3) as executor:
        tasks = {executor.submit(_container_packages, target, port, identity, data): _container_label(data, i)
                 for i, data in enumerate(containers[:_MAX_CVE_CONTAINERS], 1)}
        for task in as_completed(tasks):
            label = tasks[task]
            try:
                extracted, gaps = task.result()
                checked += 1
                omitted += gaps
                if gaps:
                    notes.append(f"Контейнер {label} · часть записей менеджера пакетов пропущена.")
                for key in extracted:
                    packages[key].add(f"Контейнер {label}")
            except InventoryUnavailable as error:
                omitted += 1
                message = ("дистрибутив не поддерживается" if str(error) == "osv_linux_unsupported"
                           else "не удалось прочитать список установленных пакетов")
                notes.append(f"Контейнер {label} · {message}.")
            except (_CaptureError, OSError, UnicodeError):
                omitted += 1
                notes.append(f"Контейнер {label} · данные недоступны.")
    inventory = ToolRun("linux_inventory", "incomplete" if omitted else "completed", checked, details=tuple(sorted(notes)))
    if not packages:
        return [], (inventory,)
    run, matches = analyze_packages(packages, skipped=omitted, context={key: {"container"} for key in packages})
    return matches, (inventory, run)


def _inspect_ssh(target: str, port: int | None, identity: Path | None, *, extended=False, cve=False) -> Check:
    code, raw, issue = _remote(target, _SSHD_COMMAND, port, identity)
    if code:
        if cve and code != 255:
            matches, os_tools = _host_package_results(target, port, identity)
            return Check(tuple(matches), issue=issue or "sshd_permissions", tools=os_tools)
        return Check(issue=issue or "sshd_permissions")
    text = raw.decode("utf-8")
    findings = check_ssh_snapshot(text, platform="unix")
    additional, tools = extra_ssh(text) if extended else ([], ())
    gap = "snapshot_incomplete" if any(item.rule == "SSH-SNAPSHOT-INCOMPLETE" for item in findings) else None
    matches, os_tools = _host_package_results(target, port, identity) if cve else ([], ())
    return Check((*findings, *additional, *matches), gap, tools=(*tools, *os_tools))


def _inspect_docker(target: str, port: int | None = None, identity: Path | None = None, *, extended=False, cve=False) -> Check:
    command = _EXT_DOCKER_COMMAND if extended else _DOCKER_COMMAND
    if cve:
        command = command.replace('{"Name":', '{"Id":{{json .Id}},"Name":', 1)
    code, raw, issue = _remote(target, command, port, identity)
    if code:
        return Check(issue=issue or {20: "docker_missing", 21: "docker_permissions", 22: "docker_limit"}.get(code, "docker_snapshot"))
    lines = raw.decode("utf-8").splitlines()
    if not lines or not re.fullmatch(r"[0-9]{1,2}", lines[0], re.ASCII) or int(lines[0]) != len(lines) - 1:
        return Check(issue="docker_snapshot")
    if lines[0] == "0":
        return Check(containers=0, tools=extra_docker([])[1] if extended else ())
    if len(lines) - 1 > _MAX_CONTAINERS:
        return Check(issue="docker_limit")
    containers = [json.loads(line) for line in lines[1:]]
    findings = []
    base = check_container_snapshot(containers)
    additional, tools = extra_docker(containers) if extended else ([], ())
    for finding in (*base, *additional):
        label = _container_label(containers[finding.line - 1], finding.line)
        findings.append(replace(finding, path=label))
    gap = "snapshot_incomplete" if any(item.rule == "CONTAINER-SNAPSHOT-INCOMPLETE" for item in findings) else None
    matches, os_tools = _docker_package_results(target, port, identity, containers) if cve else ([], ())
    return Check((*findings, *matches), gap, len(containers), (*tools, *os_tools))


def check_server(target: ServerTarget, *, progress: Callable[[str, Check], None] | None = None) -> ServerReport:
    """Collect only selected evidence and surface each result as soon as it arrives."""
    if not (target.include_web or target.include_ssh or target.include_docker):
        raise ValueError("No checks selected")
    with ThreadPoolExecutor(max_workers=3) as executor:
        tasks = {}
        options = {"extended": True} if target.extended else {}
        if target.include_web:
            website_options = {"site": True} if target.site_tools and _uses_site_runtime() else options
            tasks[executor.submit(_inspect_web, target.web, **website_options)] = "web"
        remote_options = {**options, "cve": True} if target.check_cve else options
        if target.include_ssh:
            tasks[executor.submit(_inspect_ssh, target.ssh, target.ssh_port, target.identity_file, **remote_options)] = "ssh"
        if target.include_docker:
            tasks[executor.submit(_inspect_docker, target.ssh, target.ssh_port, target.identity_file, **remote_options)] = "docker"
        results = {}
        for task in as_completed(tasks):
            name = tasks[task]
            try:
                result = task.result()
            except _CaptureError as error:
                result = Check(issue=str(error))
            except (OSError, ValueError, RecursionError):
                result = Check(issue="invalid_snapshot")
            results[name] = result
            if progress is not None:
                progress(name, result)
    return ServerReport(results.get("web"), results.get("ssh"), results.get("docker"))
