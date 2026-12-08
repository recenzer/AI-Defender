"""Review selected boundaries in a saved Docker container-inspect response."""

import re

from .model import Finding

_SOCKETS = {"/var/run/docker.sock", "/run/docker.sock", "//./pipe/docker_engine"}
_MANAGEMENT_PARENTS = {"/run", "/var/run", "//./pipe"}


def _review(container, index):
    findings = []
    incomplete = False

    def report(rule, level, summary, recommendation):
        findings.append(Finding(rule, level, "container-snapshot", index, summary, recommendation))

    host = container.get("HostConfig")
    config = container.get("Config")
    platform = container.get("Platform")
    mounts = container.get("Mounts")
    if not isinstance(host, dict) or not isinstance(config, dict):
        raise ValueError("invalid container snapshot")

    if type(host.get("Privileged")) is not bool:
        incomplete = True
    elif host["Privileged"]:
        report("CONTAINER-PRIVILEGED", "high", "The effective container configuration grants privileged mode.",
               "Remove privileged mode and grant only documented capabilities.")
    for field in ("NetworkMode", "PidMode", "IpcMode", "UTSMode", "UsernsMode"):
        mode = host.get(field)
        if not isinstance(mode, str):
            incomplete = True
        elif mode == "host":
            report(f"CONTAINER-HOST-{field.removesuffix('Mode').upper()}", "medium" if field == "UsernsMode" else "high",
                   "A container namespace is configured to share the host boundary.",
                   "Use an isolated namespace unless host sharing is required and reviewed.")

    for field in ("CapAdd", "SecurityOpt"):
        raw = host.get(field)
        if field not in host or (raw is not None and (not isinstance(raw, list) or len(raw) > 256 or
                not all(isinstance(item, str) and len(item) <= 8192 for item in raw))):
            incomplete = True
            continue
        if field == "CapAdd" and any(item.upper().removeprefix("CAP_") in {"ALL", "SYS_ADMIN"} for item in (raw or ())):
            report("CONTAINER-BROAD-CAPABILITY", "high", "Broad Linux capabilities are explicitly added.",
                   "Drop unnecessary capabilities and document those that must remain.")
        if field == "SecurityOpt" and any(item.lower() in {
            "seccomp=unconfined", "seccomp:unconfined", "apparmor=unconfined", "apparmor:unconfined",
            "label=disable", "label:disable",
        } for item in (raw or ())):
            report("CONTAINER-SECURITY-PROFILE-OFF", "high", "A confinement profile is explicitly disabled.",
                   "Use the platform default or a reviewed restrictive profile.")

    user = config.get("User")
    if not isinstance(user, str) or not isinstance(platform, str) or platform not in ("linux", "windows"):
        incomplete = True
    elif (platform == "linux" and (not user or re.fullmatch(r"root(?::.+)?|0+(?::.+)?", user))) or (
            platform == "windows" and user.lower() == "containeradministrator"):
        report("CONTAINER-ADMINISTRATIVE-USER", "medium", "The configured container user is administrative.",
               "Use an explicitly non-administrative user and verify mapped host permissions.")

    if not isinstance(mounts, list) or len(mounts) > 1024:
        incomplete = True
    else:
        for mount in mounts:
            if not isinstance(mount, dict) or not isinstance(mount.get("Type"), str):
                incomplete = True
                continue
            if mount["Type"] not in ("bind", "npipe"):
                continue
            source = mount.get("Source")
            if not isinstance(source, str) or not source or len(source) > 4096:
                incomplete = True
                continue
            normalized = source.replace("\\", "/").rstrip("/") or "/"
            if normalized.lower() in _SOCKETS or normalized.lower() in _MANAGEMENT_PARENTS:
                report("CONTAINER-DAEMON-MOUNT", "high", "A bind mount can expose a conventional daemon endpoint.",
                       "Do not expose daemon sockets or their host directories to workload containers.")
            elif normalized == "/" or re.fullmatch(r"[A-Za-z]:", normalized):
                report("CONTAINER-HOST-ROOT-MOUNT", "high", "A bind mount exposes the host filesystem root.",
                       "Mount only the smallest reviewed directory required for the workload.")

    if incomplete:
        report("CONTAINER-SNAPSHOT-INCOMPLETE", "medium", "One or more selected container fields cannot be assessed.",
               "Capture effective inspect data for the target container and review supported fields.")
    return list(dict.fromkeys(findings))


def check_container_snapshot(data) -> list[Finding]:
    containers = data if isinstance(data, list) else [data]
    if not 1 <= len(containers) <= 128 or not all(isinstance(item, dict) for item in containers):
        raise ValueError("invalid container snapshot")
    return [finding for index, item in enumerate(containers, 1) for finding in _review(item, index)]
