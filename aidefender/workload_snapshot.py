"""Review declared controls in one offline Kubernetes Pod or workload object.

This is neither full Kubernetes API validation nor live attestation. Admission
mutations, node settings, legacy profile annotations, image metadata and content,
mounted files, and effective networking or permissions are outside this review.
Only the selected fields used by the checks are validated here.
"""

from __future__ import annotations

import re

from .model import Finding

_POD_SPEC = {
    ("v1", "Pod"): ("spec",),
    ("v1", "ReplicationController"): ("spec", "template", "spec"),
    ("batch/v1", "Job"): ("spec", "template", "spec"),
    ("batch/v1", "CronJob"): ("spec", "jobTemplate", "spec", "template", "spec"),
    **dict.fromkeys(
        (("apps/v1", kind) for kind in ("Deployment", "DaemonSet", "ReplicaSet", "StatefulSet")),
        ("spec", "template", "spec"),
    ),
}
_CONTAINER_FIELDS = ("containers", "initContainers", "ephemeralContainers")
_SNAPSHOT_PATH = "workload-snapshot"
_MAX_CONTAINERS = 256
_MAX_VOLUMES = 512
_MAX_PORTS = 256
_MAX_CAPABILITIES = 128
_MAX_SHORT_FIELD = 2048
_DIGEST = re.compile(r"[^@\s]+@(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HOST_FIELDS = (
    ("hostNetwork", "WORKLOAD-HOST-NETWORK", "This pod specification enables sharing of the node's network namespace."),
    ("hostPID", "WORKLOAD-HOST-PID", "This pod specification enables sharing of the node's process namespace."),
    ("hostIPC", "WORKLOAD-HOST-IPC", "This pod specification enables sharing of the node's IPC namespace."),
)
_SENSITIVE_CAPABILITIES = (
    ({"SYS_MODULE", "SYS_RAWIO"}, "WORKLOAD-CAP-KERNEL-ACCESS", "high",
     "A container explicitly requests access to kernel modules or raw hardware I/O."),
    ({"NET_ADMIN"}, "WORKLOAD-CAP-NET-ADMIN", "medium",
     "A container explicitly requests authority to change network settings in its network namespace."),
    ({"SYS_PTRACE"}, "WORKLOAD-CAP-PROCESS-TRACE", "medium",
     "A container explicitly requests a capability for inspecting other processes in its process namespace."),
)


def _invalid() -> ValueError:
    return ValueError("Invalid or unsupported Kubernetes workload snapshot.")


def _object(parent: dict, key: str, *, required: bool = False) -> dict:
    value = parent.get(key)
    if value is None and not required:
        return {}
    if not isinstance(value, dict):
        raise _invalid()
    return value


def _array(parent: dict, key: str, limit: int, *, required: bool = False) -> list:
    value = parent.get(key)
    if value is None and not required:
        return []
    if not isinstance(value, list) or len(value) > limit or required and not value:
        raise _invalid()
    return value


def _text(value: object, *, required: bool = False) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > _MAX_SHORT_FIELD or _CONTROL.search(value):
        raise _invalid()
    return value


def _boolean(context: dict, key: str) -> bool | None:
    value = context.get(key)
    if value is not None and type(value) is not bool:
        raise _invalid()
    return value


def _number(context: dict, key: str, limit: int) -> int | None:
    value = context.get(key)
    if value is not None and (type(value) is not int or not 0 <= value <= limit):
        raise _invalid()
    return value


def _finding(rule: str, severity: str, message: str, remediation: str, line: int = 1) -> Finding:
    return Finding(rule, severity, _SNAPSHOT_PATH, line, message, remediation)


def _pod_spec(data: dict) -> dict:
    if not isinstance(data, dict):
        raise _invalid()
    key = (_text(data.get("apiVersion"), required=True), _text(data.get("kind"), required=True))
    route = _POD_SPEC.get(key)
    if route is None:
        raise _invalid()
    for field in route:
        data = _object(data, field, required=True)
    return data


def _is_windows(spec: dict) -> bool:
    name = _text(_object(spec, "os").get("name"))
    selector = _text(_object(spec, "nodeSelector").get("kubernetes.io/os"))
    if name not in {None, "linux", "windows"}:
        raise _invalid()
    return (name if name is not None else selector) == "windows"


def _profile(context: dict, field: str) -> str | None:
    value = _object(context, field)
    if context.get(field) is None:
        return None
    kind = _text(value.get("type"), required=True)
    local = _text(value.get("localhostProfile"))
    if kind not in {"Unconfined", "RuntimeDefault", "Localhost"} or bool(local) != (kind == "Localhost"):
        raise _invalid()
    return kind


def _inherit(override, shared):
    return shared if override is None else override


def _host_process(context: dict) -> bool | None:
    return _boolean(_object(context, "windowsOptions"), "hostProcess")


def _pod_checks(spec: dict) -> list[Finding]:
    findings = []
    for key, rule, message in _HOST_FIELDS:
        if _boolean(spec, key):
            findings.append(_finding(rule, "high", message, "Disable host namespace sharing unless a reviewed system workload requires it."))
    if _boolean(spec, "shareProcessNamespace") and spec.get("hostPID") is not True:
        findings.append(_finding("WORKLOAD-POD-PID-SHARED", "low",
                                 "This workload explicitly shares a process namespace among containers in the pod.",
                                 "Keep processes isolated across containers unless shared visibility is required and reviewed."))
    if _boolean(spec, "automountServiceAccountToken") is True and _text(
            spec.get("serviceAccountName") or spec.get("serviceAccount") or None) in {None, "default"}:
        findings.append(_finding("WORKLOAD-DEFAULT-SERVICE-ACCOUNT-TOKEN", "low",
                                 "The workload explicitly requests an automatically mounted token for the default service account.",
                                 "Disable token automount when the API is unused or use a dedicated least-privilege service account."))
    has_host_path = False
    for volume in _array(spec, "volumes", _MAX_VOLUMES):
        if not isinstance(volume, dict):
            raise _invalid()
        host_path = _object(volume, "hostPath")
        if volume.get("hostPath") is not None:
            _text(host_path.get("path"), required=True)
            has_host_path = True
    if has_host_path:
        findings.append(_finding("WORKLOAD-HOST-PATH", "high", "This pod specification declares a hostPath volume.",
                                 "Use dedicated workload storage and restrict exceptions in admission policy."))
    return findings


def _identity(run_as_root_guard: bool | None, uid: int | None, line: int) -> list[Finding]:
    if uid == 0:
        if run_as_root_guard is True:
            return [_finding("WORKLOAD-UID-CONFLICT", "medium", "A container resolves to UID 0 while requiring a non-root identity.",
                             "Set a nonzero runAsUser or use an image with a compatible non-root identity.", line)]
        return [_finding("WORKLOAD-UID-ROOT", "high", "A container explicitly requests root (UID 0) inside the container.",
                         "Use a dedicated non-root user and enforce runAsNonRoot where compatible.", line)]
    if uid is None and run_as_root_guard is not True:
        return [_finding("WORKLOAD-NONROOT-GUARD-ABSENT", "low", "The effective specification supplies neither a nonzero UID nor runAsNonRoot true.",
                         "Set a nonzero runAsUser or require runAsNonRoot; the image's runtime identity was not inspected.", line)]
    return []


def _linux(context: dict, shared: tuple, line: int) -> list[Finding]:
    shared_nonroot, shared_uid, shared_seccomp, shared_apparmor = shared
    run_as_nonroot = _inherit(_boolean(context, "runAsNonRoot"), shared_nonroot)
    uid = _inherit(_number(context, "runAsUser", 2**63 - 1), shared_uid)
    seccomp = _inherit(_profile(context, "seccompProfile"), shared_seccomp)
    apparmor = _inherit(_profile(context, "appArmorProfile"), shared_apparmor)
    findings = _identity(run_as_nonroot, uid, line)
    privileged = _boolean(context, "privileged")
    escalation = _boolean(context, "allowPrivilegeEscalation")
    capabilities = _object(context, "capabilities")
    additions = {_text(value, required=True).removeprefix("CAP_")
                 for value in _array(capabilities, "add", _MAX_CAPABILITIES)}
    drops = {_text(value, required=True) for value in _array(capabilities, "drop", _MAX_CAPABILITIES)}
    if privileged:
        findings.append(_finding("WORKLOAD-PRIVILEGED", "high", "A container explicitly requests privileged mode.",
                                 "Disable privileged mode and grant only the reviewed capabilities required by the workload.", line))
    if "SYS_ADMIN" in additions:
        findings.append(_finding("WORKLOAD-CAP-SYS-ADMIN", "high", "A container explicitly adds the broad Linux SYS_ADMIN capability.",
                                 "Remove SYS_ADMIN; it also prevents allowPrivilegeEscalation from enforcing a denial.", line))
    for selected, rule, severity, message in _SENSITIVE_CAPABILITIES:
        if not privileged and additions.intersection(selected):
            findings.append(_finding(rule, severity, message,
                                     "Remove the capability unless a documented, least-privilege requirement justifies it.", line))
    if not privileged and _text(context.get("procMount")) == "Unmasked":
        findings.append(_finding("WORKLOAD-PROC-MASK-OFF", "medium",
                                 "A container explicitly requests an unmasked procfs.",
                                 "Use the default procfs masking unless the workload requires reviewed access to those paths.", line))
    if escalation is True:
        findings.append(_finding("WORKLOAD-ESCALATION", "medium", "A container explicitly allows privilege escalation.",
                                 "Set allowPrivilegeEscalation false and remove privileges that bypass the setting.", line))
    elif escalation is None:
        findings.append(_finding("WORKLOAD-ESCALATION-ABSENT", "low", "A container does not explicitly deny privilege escalation in this snapshot.",
                                 "Declare allowPrivilegeEscalation false or verify it is enforced by admission.", line))
    if "ALL" not in drops:
        findings.append(_finding("WORKLOAD-DROP-ALL-ABSENT", "low", "A container does not explicitly drop all default Linux capabilities.",
                                 "Drop ALL capabilities and add back only the capabilities needed to operate.", line))
    if seccomp == "Unconfined":
        findings.append(_finding("WORKLOAD-SECCOMP-OFF", "high", "The effective specification explicitly selects an unconfined seccomp profile.",
                                 "Choose RuntimeDefault or an approved Localhost seccomp profile.", line))
    elif seccomp is None:
        findings.append(_finding("WORKLOAD-SECCOMP-ABSENT", "low", "No seccomp profile is specified for the container or its pod.",
                                 "Declare a profile or confirm the node's seccomp defaults; the actual profile was not inspected.", line))
    if apparmor == "Unconfined":
        findings.append(_finding("WORKLOAD-APPARMOR-OFF", "medium", "The effective specification explicitly selects an unconfined AppArmor profile.",
                                 "Choose RuntimeDefault or an approved Localhost AppArmor profile on capable nodes.", line))
    read_only = _boolean(context, "readOnlyRootFilesystem")
    if read_only is False:
        findings.append(_finding("WORKLOAD-READONLY-ROOT-OFF", "medium", "A container explicitly requests a writable root filesystem.",
                                 "Make the root filesystem read-only and use separate mounts for intentional writes.", line))
    elif read_only is None:
        findings.append(_finding("WORKLOAD-READONLY-ROOT-ABSENT", "low", "A container does not declare a read-only root filesystem in this snapshot.",
                                 "Make the root filesystem read-only and use separate mounts for intentional writes.", line))
    return findings


def _ports(container: dict) -> bool:
    mapped = False
    for port in _array(container, "ports", _MAX_PORTS):
        if not isinstance(port, dict):
            raise _invalid()
        host_port = _number(port, "hostPort", 65535)
        mapped = mapped or bool(host_port)
    return mapped


def _bidirectional_mount(container: dict) -> bool:
    found = False
    for mount in _array(container, "volumeMounts", _MAX_VOLUMES):
        if not isinstance(mount, dict):
            raise _invalid()
        found |= _text(mount.get("mountPropagation")) == "Bidirectional"
    return found


def check_workload_snapshot(data: dict) -> list[Finding]:
    """Check a single recognized object without accessing Kubernetes or its registry."""
    spec = _pod_spec(data)
    windows = _is_windows(spec)
    pod_context = _object(spec, "securityContext")
    shared_host_process = _host_process(pod_context)
    shared_linux = () if windows else (
        _boolean(pod_context, "runAsNonRoot"),
        _number(pod_context, "runAsUser", 2**63 - 1),
        _profile(pod_context, "seccompProfile"),
        _profile(pod_context, "appArmorProfile"),
    )
    findings = _pod_checks(spec)
    line = 0
    for field in _CONTAINER_FIELDS:
        entries = _array(spec, field, _MAX_CONTAINERS, required=field == "containers")
        for container in entries:
            line += 1
            if line > _MAX_CONTAINERS or not isinstance(container, dict):
                raise _invalid()
            image = _text(container.get("image"), required=True)
            if not _DIGEST.fullmatch(image):
                findings.append(_finding("WORKLOAD-IMAGE-UNPINNED", "low", "A container image reference has no recognized immutable digest pin.",
                                         "Pin a verified image digest; separately verify its publisher and contents.", line))
            context = _object(container, "securityContext")
            if _inherit(_host_process(context), shared_host_process):
                findings.append(_finding("WORKLOAD-HOSTPROCESS", "high", "A container requests Windows HostProcess mode in the effective specification.",
                                         "Run normally isolated Windows containers unless host access is explicitly reviewed.", line))
            if not windows:
                findings.extend(_linux(context, shared_linux, line))
                if _bidirectional_mount(container):
                    findings.append(_finding("WORKLOAD-BIDIRECTIONAL-MOUNT-PROPAGATION", "medium",
                                             "A volume mount selects propagation from the container back to the node.",
                                             "Use None or HostToContainer propagation unless bidirectional sharing is required and reviewed.",
                                             line))
            if _ports(container):
                findings.append(_finding("WORKLOAD-HOST-PORT", "medium", "A container explicitly maps a port on the node.",
                                         "Prefer a controlled service or ingress and verify network reachability separately.", line))
    return findings
