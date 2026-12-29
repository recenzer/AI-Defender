"""Review selected boundaries in a saved Docker container-inspect response."""

from ipaddress import ip_address
from pathlib import PurePosixPath
import re

from .container_ports import exposed_service
from .model import Finding

_SOCKETS = {"/var/run/docker.sock", "/run/docker.sock", "//./pipe/docker_engine"}
_MANAGEMENT_PARENTS = {"/run", "/var/run", "//./pipe"}
_ENDPOINT = re.compile(r"([0-9]{1,5})/(tcp|udp|sctp)", re.ASCII)
_HOST_PORT = re.compile(r"[0-9]{1,5}", re.ASCII)
_CREDENTIAL_SOURCE = re.compile(
    r"/(?:etc(?:/shadow-?|/ssh(?:/ssh_host_(?:rsa|dsa|ecdsa|ed25519)_key)?)?"
    r"|(?:root|home/(?!\.\./)[^/]+)/(?:\.ssh(?:/id_(?:rsa|dsa|ecdsa|ecdsa_sk|ed25519|ed25519_sk|mldsa44_ed25519))?"
    r"|\.aws(?:/credentials)?|\.kube(?:/config)?|\.docker(?:/config\.json)?))"
)
_DEVICE_ALL = re.compile(r"a[ \t]+\*:\*[ \t]+(?:rwm|rmw|wrm|wmr|mrw|mwr)", re.ASCII)
_HOST_DEVICES = {"/dev/mem", "/dev/kmem", "/dev/port", "/dev/kmsg"}


def _linux_hardening(host, report):
    if host.get("CgroupnsMode") == "host":
        report("CONTAINER-HOST-CGROUPNS", "medium", "The container shares the host cgroup namespace.",
               "Use a private cgroup namespace unless host visibility is needed and reviewed.")
    if host.get("ReadonlyRootfs") is False:
        report("CONTAINER-WRITABLE-ROOT", "low", "The container has a writable root filesystem.",
               "Use a read-only root filesystem with dedicated writable mounts where compatible.")
    pid_mode = host.get("PidMode")
    if isinstance(pid_mode, str) and pid_mode.startswith("container:") and pid_mode.removeprefix("container:"):
        report("CONTAINER-PEER-PID-NAMESPACE", "medium", "The container joins another container's process namespace.",
               "Use a private process namespace unless the two workloads share a reviewed trust boundary.")
    if host.get("Privileged") is not True:
        if host.get("MaskedPaths") == [] and host.get("ReadonlyPaths") == []:
            report("CONTAINER-SYSTEM-PATHS-UNCONFINED", "medium", "Both masked and read-only system path lists are empty.",
                   "Keep the Docker default protection for system paths or provide a reviewed restrictive policy.")
        rules = host.get("DeviceCgroupRules")
        if isinstance(rules, list) and len(rules) <= 1024 and any(
                isinstance(rule, str) and _DEVICE_ALL.fullmatch(rule.strip()) for rule in rules):
            report("CONTAINER-DEVICE-ACCESS-ALL", "high", "A device cgroup rule grants access to all device types and numbers.",
                   "Allow only reviewed, workload-specific devices and access modes.")
        devices = host.get("Devices")
        if isinstance(devices, list) and len(devices) <= 1024 and any(
                isinstance(device, dict) and isinstance(device.get("PathOnHost"), str)
                and device["PathOnHost"] in _HOST_DEVICES for device in devices):
            report("CONTAINER-SENSITIVE-HOST-DEVICE", "high", "The container explicitly receives a sensitive host device.",
                   "Remove unnecessary access to host memory, I/O ports and kernel log devices.")


def _review_ports(network, report):
    if not isinstance(network, dict) or "Ports" not in network:
        return False
    ports = network["Ports"]
    if ports is None:
        return True
    if not isinstance(ports, dict) or len(ports) > 1024:
        return False

    complete = True
    for endpoint, bindings in ports.items():
        match = _ENDPOINT.fullmatch(endpoint) if isinstance(endpoint, str) else None
        if match is None or not 1 <= int(match[1]) <= 65535:
            complete = False
            continue
        if bindings is None:
            continue  # Exposed in image metadata, without a host publication.
        if not isinstance(bindings, list) or len(bindings) > 128:
            complete = False
            continue
        port, protocol = int(match[1]), match[2]
        for binding in bindings:
            if not isinstance(binding, dict):
                complete = False
                continue
            host, host_port = binding.get("HostIp"), binding.get("HostPort")
            try:
                address = ip_address(host) if isinstance(host, str) and len(host) <= 45 and "%" not in host else None
            except ValueError:
                address = None
            if address is None or not isinstance(host_port, str):
                complete = False
                continue
            # An empty host port is a real publication in Docker's routed mode.
            if not ((host_port == "" and address.is_unspecified) or
                    (_HOST_PORT.fullmatch(host_port) and 1 <= int(host_port) <= 65535)):
                complete = False
                continue
            exposed = exposed_service(port, port, protocol, str(address))
            if exposed is not None:
                severity, service = exposed
                report("CONTAINER-SENSITIVE-PORT-PUBLISHED", severity,
                       f"Docker publishes a port commonly used by {service} ({port}/{protocol}) beyond loopback.",
                       "Remove unnecessary publication or restrict access to the intended interface and clients.")
    return complete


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
        if field == "CapAdd" and platform == "linux" and host.get("Privileged") is not True and any(
                item.upper().removeprefix("CAP_") in {"SYS_MODULE", "SYS_RAWIO"} for item in (raw or ())):
            report("CONTAINER-HOST-KERNEL-CAPABILITY", "high", "The container explicitly adds a capability for kernel modules or raw hardware I/O.",
                   "Remove SYS_MODULE and SYS_RAWIO and keep host device or module operations outside the workload.")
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
    if platform == "linux":
        _linux_hardening(host, report)

    # Older saved snapshots may omit this entire section.
    if "NetworkSettings" in container and not _review_ports(container["NetworkSettings"], report):
        incomplete = True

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
            if platform == "linux" and mount.get("Propagation") in ("shared", "rshared"):
                report("CONTAINER-BIDIRECTIONAL-MOUNT-PROPAGATION", "medium",
                       "A bind mount selects propagation from the container back to the host.",
                       "Use private or one-way propagation unless bidirectional sharing is required by a reviewed system workload.")
            if normalized.lower() in _SOCKETS or normalized.lower() in _MANAGEMENT_PARENTS:
                report("CONTAINER-DAEMON-MOUNT", "high", "A bind mount can expose a conventional daemon endpoint.",
                       "Do not expose daemon sockets or their host directories to workload containers.")
            elif normalized == "/" or re.fullmatch(r"[A-Za-z]:", normalized):
                report("CONTAINER-HOST-ROOT-MOUNT", "high", "A bind mount exposes the host filesystem root.",
                       "Mount only the smallest reviewed directory required for the workload.")
            elif (platform == "linux" and mount["Type"] == "bind"
                  and _CREDENTIAL_SOURCE.fullmatch(str(PurePosixPath(source)))):
                # Read-only mounts can still disclose host files to the workload.
                report("CONTAINER-HOST-CREDENTIAL-MOUNT", "high",
                       "A bind mount includes a conventional host credential location, even if mounted read-only.",
                       "Remove the host credential mount and supply only the workload-specific secrets it needs.")

    if incomplete:
        report("CONTAINER-SNAPSHOT-INCOMPLETE", "medium", "One or more selected container fields cannot be assessed.",
               "Capture effective inspect data for the target container and review supported fields.")
    return list(dict.fromkeys(findings))


def check_container_snapshot(data) -> list[Finding]:
    containers = data if isinstance(data, list) else [data]
    if not 1 <= len(containers) <= 128 or not all(isinstance(item, dict) for item in containers):
        raise ValueError("invalid container snapshot")
    return [finding for index, item in enumerate(containers, 1) for finding in _review(item, index)]
