"""Conservative checks for explicit literal deployment settings.

YAML support is limited to plain-key block mappings and sequences. This module
does not expand YAML aliases, merges, includes, templates, substitutions, custom
tags, or flow objects, and does not resolve effective manifests or server state.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import partial
from ipaddress import ip_address
from pathlib import PurePosixPath
from shlex import shlex

from .android_config import scan_android
from .aspnet_config import scan_aspnet_compose, scan_aspnet_kubernetes
from .container_ports import exposed_service
from .docker_daemon import scan_docker_daemon
from .model import Finding
from .package_config import PACKAGE_FILES, scan_package_config
from .service_config import SERVICE_FILES, scan_service_config
from .spring_config import scan_spring_config


_LIST = "[]"
_MAPPING = re.compile(r"([A-Za-z0-9_][A-Za-z0-9_./-]*):(?:\s+(.*)|$)")
_BLOCK = re.compile(r"[|>](?:[1-9][+-]?|[+-][1-9]?|)")
_COMPOSE = re.compile(r"(?:docker-)?compose(?:\.[a-z0-9_-]+)*\.ya?ml$")
_COMMIT = re.compile(r"[0-9a-fA-F]{40}\Z")
_DIGEST = re.compile(r"@sha256:[0-9a-fA-F]{64}\Z")
_DOCKER_SOCKET = re.compile(r"(?:/var/run/docker\.sock|/run/docker\.sock|//\./pipe/docker_engine)(?::|$)")
_ROOT = re.compile(r"(?:0+|root)(?::\S+)?\Z", re.IGNORECASE)
_HEREDOC = re.compile(r"(?:^|\s)<<-?['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?(?:\s|$)")
_KUBE_SPEC = {
    "Pod": ("spec",),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
    **dict.fromkeys(
        ("Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "ReplicationController"),
        ("spec", "template", "spec"),
    ),
}
_CONTAINERS = ("containers", "initContainers", "ephemeralContainers")
_CONTAINER_SECURITY = frozenset((name, _LIST, "securityContext") for name in _CONTAINERS)
_CONTAINER_ENV = frozenset((name, _LIST, "env", _LIST) for name in _CONTAINERS)
_NODE_TLS = "NODE_TLS_REJECT_UNAUTHORIZED"
_SYS_ADMIN = {"SYS_ADMIN", "CAP_SYS_ADMIN"}
_YAML_NULL = {"null", "Null", "NULL", "~"}
_PORT_RANGE = re.compile(r"([0-9]{1,5})(?:-([0-9]{1,5}))?\Z")
_PORT_MAPPING_FIELDS = {"target", "published", "host_ip", "protocol", "mode"}
_COMPOSE_SECURITY_OPTIONS = {
    "apparmor=unconfined": ("APPARMOR-OFF", "disables the AppArmor profile",
                           "Use the default profile or a reviewed custom profile."),
    "label=disable": ("SELINUX-OFF", "disables SELinux labeling",
                      "Keep SELinux separation enabled and apply appropriate volume labels."),
    "no-new-privileges=false": ("NEW-PRIVILEGES-ALLOWED", "explicitly permits new privileges",
                                "Enable no-new-privileges if the workload does not require setuid transitions."),
}
_KUBE_RBAC_API = "rbac.authorization.k8s.io/v1"
_KUBE_ADMIN_SUBJECTS = {
    ("Group", "system:unauthenticated"): (
        "ANONYMOUS-CLUSTER-ADMIN", "A cluster-admin binding includes unauthenticated requests.",
        "Remove the unauthenticated group from administrative bindings."),
    ("Group", "system:authenticated"): (
        "ALL-AUTHENTICATED-CLUSTER-ADMIN", "A cluster-admin binding includes every authenticated identity.",
        "Bind named administrator groups or dedicated service accounts with narrowly scoped privileges."),
    ("ServiceAccount", "default"): (
        "DEFAULT-SA-CLUSTER-ADMIN", "A cluster-admin binding grants access to a namespace's default service account.",
        "Use a dedicated service account and bind only the permissions its workload requires."),
}


@dataclass(frozen=True)
class _Entry:
    path: tuple[str, ...]
    value: str
    line: int
    list_items: tuple[int, ...]
    raw: str
    opaque: bool = False


def _strip_yaml_comment(value: str) -> str:
    quote = None
    offset = 0
    while offset < len(value):
        char = value[offset]
        previous = value[offset - 1] if offset else " "
        if quote == '"' and char == "\\":
            offset += 2
            continue
        if quote == "'" and value[offset:offset + 2] == "''":
            offset += 2
            continue
        if quote is not None:
            if char == quote:
                quote = None
        elif char in {"'", '"'} and (previous.isspace() or previous in ":,[{"):
            quote = char
        elif char == "#" and previous.isspace():
            return value[:offset].rstrip()
        offset += 1
    return value.rstrip()


def _scalar(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def _yaml_entry(stack: list[tuple[int, str, int]], raw: str, line: int, *, opaque: bool = False) -> _Entry:
    return _Entry(tuple(key for _, key, _ in stack), _scalar(raw), line,
                  tuple(start for _, key, start in stack if key == _LIST), raw, opaque)


def _yaml_documents(text: str, *, keep_opaque: bool = False) -> list[list[_Entry]]:
    documents: list[list[_Entry]] = [[]]
    stack: list[tuple[int, str, int]] = []
    opaque_indent = None
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.lstrip(" ")
        indent = len(raw) - len(stripped)
        if not stripped or stripped.startswith(("#", "\t")):
            continue
        if opaque_indent is not None:
            if indent > opaque_indent:
                continue
            opaque_indent = None
        stripped = _strip_yaml_comment(stripped)
        if not indent and stripped in {"---", "..."}:
            if documents[-1]:
                documents.append([])
            stack.clear()
            continue
        item = re.match(r"-(?: +|$)", stripped)
        item_indent = indent
        while stack and (
            stack[-1][0] > indent
            or stack[-1][0] == indent and (not item or stack[-1][1] == _LIST)
        ):
            stack.pop()
        if item:
            stack.append((indent, _LIST, lineno))
            indent += item.end()
            stripped = stripped[item.end():]
        mapping = _MAPPING.fullmatch(stripped)
        if mapping is None:
            if item and stripped:
                if _BLOCK.fullmatch(stripped) or stripped.startswith(("{", "[", "&", "*", "!")):
                    opaque_indent = item_indent
                    if keep_opaque:
                        documents[-1].append(_yaml_entry(stack, stripped, lineno, opaque=True))
                else:
                    documents[-1].append(_yaml_entry(stack, stripped, lineno))
            elif not item:
                # Unsupported multiline structure: do not infer the meaning of its children.
                opaque_indent = indent
            continue
        key, value = mapping.groups()
        value = value or ""
        stack.append((indent, key, lineno))
        if _BLOCK.fullmatch(value) or value.startswith(("&", "*", "!", "{", "[")):
            opaque_indent = indent
            if keep_opaque:
                documents[-1].append(_yaml_entry(stack, value, lineno, opaque=True))
            continue
        documents[-1].append(_yaml_entry(stack, value, lineno))
    return documents


def _finding(path: str, line: int, rule: str, severity: str, message: str, remediation: str) -> Finding:
    return Finding(rule=rule, severity=severity, path=path, line=line, message=message, remediation=remediation)


def _node_tls_finding(path: str, line: int) -> Finding:
    return _finding(
        path, line, "CFG-NODE-TLS-VERIFICATION-DISABLED", "high",
        "This environment setting disables default TLS certificate verification for Node.js processes.",
        "Remove the setting and configure the required certificate trust roots.",
    )


def _port_range(value: str, *, published: bool = False) -> tuple[int, int] | None:
    match = _PORT_RANGE.fullmatch(value)
    if match is None:
        return None
    first = int(match[1])
    last = int(match[2]) if match[2] is not None else first
    if first < (0 if published else 1) or first > last or last > 65535:
        return None
    return first, last


def _short_compose_port(entry: _Entry) -> tuple[int, int, str, str | None] | None:
    ports, sep, protocol = entry.value.partition("/")
    parts = ports.rsplit(":", 2)
    # Keep YAML 1.1 sexagesimal coercion and complex plain scalars out of the scan.
    if len(parts) > 1 and not entry.raw.startswith(('"', "'")):
        return None
    target = _port_range(parts[-1])
    if target is None:
        return None
    if len(parts) > 1 and parts[-2]:
        published = _port_range(parts[-2], published=True)
        if published is None or (target[0] != target[1] and published[1] - published[0] != target[1] - target[0]):
            return None
    host = parts[0] if len(parts) == 3 else None
    return *target, protocol if sep else "tcp", host or None


def _long_compose_port(fields: dict[str, _Entry]) -> tuple[int, int, str, str | None] | None:
    if "target" not in fields or any(entry.opaque or not entry.raw for entry in fields.values()):
        return None
    target = _port_range(fields["target"].value)
    if target is None or target[0] != target[1]:
        return None
    if "published" in fields and _port_range(fields["published"].value, published=True) is None:
        return None
    if "mode" in fields and fields["mode"].value not in {"host", "ingress"}:
        return None
    return *target, fields["protocol"].value if "protocol" in fields else "tcp", (
        fields["host_ip"].value if "host_ip" in fields else None
    )


def _compose_port_findings(path: str, entries: list[_Entry]) -> list[Finding]:
    host_services = set()
    short_ports = []
    long_ports: dict[tuple[str, int], dict[str, _Entry]] = {}
    ambiguous = set()
    for entry in entries:
        if len(entry.path) < 3 or entry.path[0] != "services":
            continue
        service, option = entry.path[1], entry.path[2:]
        if option == ("network_mode",) and (entry.opaque or entry.value == "host"):
            host_services.add(service)
        if option[:2] != ("ports", _LIST) or len(entry.list_items) != 1:
            continue
        port_id = service, entry.list_items[0]
        if len(option) == 2:
            ambiguous.add(port_id)  # A list entry cannot also be a block mapping.
            if not entry.opaque:
                short_ports.append((service, entry.line, _short_compose_port(entry)))
        elif len(option) == 3 and option[2] in _PORT_MAPPING_FIELDS:
            fields = long_ports.setdefault(port_id, {})
            if option[2] in fields:
                ambiguous.add(port_id)
            fields[option[2]] = entry

    candidates = short_ports + [
        (service, fields["target"].line, _long_compose_port(fields))
        for (service, start), fields in long_ports.items()
        if (service, start) not in ambiguous and "target" in fields
    ]
    findings = []
    for service, line, port in candidates:
        if service in host_services or port is None:
            continue
        risk = exposed_service(*port)
        if risk is None:
            continue
        severity, label = risk
        findings.append(_finding(
            path, line, "CFG-COMPOSE-SENSITIVE-PORT-PUBLISHED", severity,
            f"Compose can publish a port commonly used by {label} on a non-loopback interface.",
            "Remove the host port mapping if only containers use the service, or bind it to a reviewed interface.",
        ))
    return findings


def _compose(path: str, entries: list[_Entry]) -> list[Finding]:
    findings = scan_aspnet_compose(path, entries)
    findings.extend(_compose_port_findings(path, entries))
    node_tls: dict[str, _Entry | None] = {}
    security_options: dict[tuple[str, str], _Entry] = {}
    for entry in entries:
        if len(entry.path) < 3 or entry.path[0] != "services" or entry.path[1] == _LIST:
            continue
        option = entry.path[2:]
        if option == ("environment", _NODE_TLS):
            node_tls[entry.path[1]] = entry if not entry.opaque and entry.value == "0" else None
        elif option == ("environment", _LIST):
            name, _, value = entry.value.partition("=")
            if not entry.opaque and name == _NODE_TLS:
                node_tls[entry.path[1]] = entry if value == "0" else None
        if option == ("security_opt", _LIST):
            normalized = entry.value.replace(":", "=", 1)
            name = normalized.partition("=")[0]
            if name in {"apparmor", "no-new-privileges"}:
                security_options[(entry.path[1], name)] = entry
        if entry.opaque:
            continue
        if option in {("privileged",), ("build", "privileged")} and entry.value.lower() == "true":
            findings.append(_finding(
                path, entry.line, "CFG-COMPOSE-PRIVILEGED", "high", "A Compose service requests privileged access.",
                "Remove privileged mode and grant only the specific capabilities the service needs.",
            ))
        elif option in {("pid",), ("ipc",), ("userns_mode",), ("network_mode",)} and entry.value == "host":
            findings.append(_finding(
                path, entry.line, "CFG-COMPOSE-HOST-NAMESPACE", "medium", "A Compose service shares a host namespace.",
                "Use a dedicated container namespace unless direct host sharing is required and reviewed.",
            ))
        elif option in {("volumes", _LIST), ("volumes", _LIST, "source")} and _DOCKER_SOCKET.match(entry.value):
            findings.append(_finding(
                path, entry.line, "CFG-COMPOSE-DOCKER-SOCKET", "high", "A Compose service mounts the Docker daemon socket.",
                "Remove the socket mount or use a separate broker with narrowly scoped authorization.",
            ))
        elif option == ("cap_add", _LIST) and entry.value.upper() in _SYS_ADMIN:
            findings.append(_finding(
                path, entry.line, "CFG-COMPOSE-SYS-ADMIN", "high", "A Compose service explicitly requests CAP_SYS_ADMIN.",
                "Remove CAP_SYS_ADMIN and give the service only the capabilities needed for its work.",
            ))
        elif option == ("security_opt", _LIST) and entry.value in {"seccomp=unconfined", "seccomp:unconfined"}:
            findings.append(_finding(
                path, entry.line, "CFG-COMPOSE-SECCOMP-OFF", "high",
                "A Compose service explicitly disables seccomp confinement.",
                "Remove the unconfined setting to use the default profile or select an approved custom profile.",
            ))
        else:
            findings.extend(_compose_hardening(path, entry, option))
    for entry in security_options.values():
        finding = _compose_security_option(path, entry)
        if finding:
            findings.append(finding)
    findings.extend(_node_tls_finding(path, entry.line) for entry in node_tls.values() if entry is not None)
    return findings


def _compose_security_option(path: str, entry: _Entry) -> Finding | None:
    check = _COMPOSE_SECURITY_OPTIONS.get(entry.value.replace(":", "=", 1))
    if check and not entry.opaque:
        rule, condition, fix = check
        return _finding(path, entry.line, "CFG-COMPOSE-" + rule, "medium",
                        f"A Compose service {condition}.", fix)
    return None


def _compose_hardening(path: str, entry: _Entry, option: tuple[str, ...]) -> list[Finding]:
    value = entry.value
    if option == ("security_opt", _LIST) and value in {"label=disable", "label:disable"}:
        finding = _compose_security_option(path, entry)
        return [finding] if finding else []
    elif option == ("build", "network") and value == "host":
        return [_finding(path, entry.line, "CFG-COMPOSE-BUILD-HOST-NETWORK", "medium",
                         "Compose requests host networking during image build steps.",
                         "Use the default build network or disable networking for build steps that need no access.")]
    return []


def _kubernetes_node_tls(path: str, entries: list[_Entry], prefix: tuple[str, ...]) -> list[Finding]:
    env_items: dict[tuple[int, ...], dict[str, _Entry]] = {}
    for entry in entries:
        option = entry.path[len(prefix):]
        if entry.path[:len(prefix)] != prefix or option[:-1] not in _CONTAINER_ENV or len(entry.list_items) != 2:
            continue
        if option[-1] in {"name", "value", "valueFrom"}:
            env_items.setdefault(entry.list_items, {})[option[-1]] = entry
    settings: dict[int, _Entry | None] = {}
    for (container, _), fields in env_items.items():
        name = fields.get("name")
        if name is None or name.opaque or name.value != _NODE_TLS:
            continue
        value = fields.get("value")
        reference = fields.get("valueFrom")
        literal_zero = value is not None and not value.opaque and value.raw in {'"0"', "'0'"}
        settings[container] = value if literal_zero and (reference is None or reference.raw in _YAML_NULL) else None
    return [_node_tls_finding(path, entry.line) for entry in settings.values() if entry is not None]


def _kubernetes(path: str, entries: list[_Entry]) -> list[Finding]:
    header = {entry.path[0]: entry.value for entry in entries if len(entry.path) == 1 and not entry.opaque}
    if header.get("apiVersion") == _KUBE_RBAC_API:
        return _kubernetes_rbac(path, header.get("kind"), entries)
    if (header.get("apiVersion"), header.get("kind")) in {
        ("networking.k8s.io/v1", "NetworkPolicy"),
        ("admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration"),
        ("v1", "Secret"),
        ("v1", "Service"),
    }:
        return _kubernetes_resource(path, header["kind"], entries)
    if header.get("apiVersion", "").split("/", 1)[0] not in {"v1", "apps", "batch"}:
        return []
    prefix = _KUBE_SPEC.get(header.get("kind", ""))
    if prefix is None:
        return []
    findings = scan_aspnet_kubernetes(path, entries, prefix)
    findings.extend(_kubernetes_node_tls(path, entries, prefix))
    platform_paths = (("os", "name"), ("nodeSelector", "kubernetes.io/os"))
    platform = {entry.path[len(prefix):]: entry.value for entry in entries
                if not entry.opaque and entry.path[:len(prefix)] == prefix
                and entry.path[len(prefix):] in platform_paths}
    windows = platform.get(platform_paths[0], platform.get(platform_paths[1])) == "windows"
    for entry in entries:
        if entry.opaque or entry.path[:len(prefix)] != prefix:
            continue
        option = entry.path[len(prefix):]
        value = entry.value.lower()
        if option in {("hostPID",), ("hostIPC",), ("hostNetwork",)} and value == "true":
            findings.append(_finding(
                path, entry.line, "CFG-KUBE-HOST-NAMESPACE", "high", "A Kubernetes workload requests a host namespace.",
                "Disable host namespace sharing for application workloads and enforce an admission policy.",
            ))
        elif option == ("volumes", _LIST, "hostPath", "path") and value:
            findings.append(_finding(
                path, entry.line, "CFG-KUBE-HOST-PATH", "high", "A Kubernetes workload mounts a host filesystem path.",
                "Replace the hostPath volume with dedicated storage; restrict exceptions via admission policy.",
            ))
        elif (not windows and option == ("securityContext", "seccompProfile", "type")
              and entry.value == "Unconfined"):
            findings.append(_finding(
                path, entry.line, "CFG-KUBE-SECCOMP-OFF", "high",
                "A Kubernetes pod explicitly selects an unconfined default seccomp profile.",
                "Use RuntimeDefault or a reviewed localhost seccomp profile.",
            ))
        elif option[:3] in _CONTAINER_SECURITY:
            if option[3:] == ("privileged",) and value == "true":
                findings.append(_finding(
                    path, entry.line, "CFG-KUBE-PRIVILEGED", "high", "A Kubernetes container requests privileged access.",
                    "Disable privileged mode and use an appropriate Pod Security Standard.",
                ))
            elif option[3:] == ("allowPrivilegeEscalation",) and value == "true":
                findings.append(_finding(
                    path, entry.line, "CFG-KUBE-ESCALATION", "medium", "A Kubernetes container explicitly permits privilege escalation.",
                    "Set allowPrivilegeEscalation to false and test the workload with reduced permissions.",
                ))
            elif not windows and option[3:] == ("seccompProfile", "type") and entry.value == "Unconfined":
                findings.append(_finding(
                    path, entry.line, "CFG-KUBE-SECCOMP-OFF", "high", "A Kubernetes container explicitly disables seccomp confinement.",
                    "Use RuntimeDefault or a reviewed localhost seccomp profile.",
                ))
            elif not windows and option[3:] == ("capabilities", "add", _LIST) and entry.value in _SYS_ADMIN:
                findings.append(_finding(
                    path, entry.line, "CFG-KUBE-SYS-ADMIN", "high",
                    "A Kubernetes container explicitly requests CAP_SYS_ADMIN.",
                    "Remove CAP_SYS_ADMIN and apply an appropriate Pod Security Standard.",
                ))
        if (option == ("securityContext", "windowsOptions", "runAsUserName") or
                option[:3] in _CONTAINER_SECURITY and option[3:] == ("windowsOptions", "runAsUserName")):
            if value == "containeradministrator":
                findings.append(_finding(
                    path, entry.line, "CFG-KUBE-WINDOWS-ADMIN-USER", "medium",
                    "A workload explicitly selects the Windows ContainerAdministrator user.",
                    "Use ContainerUser or an account with only the permissions the application requires.",
                ))
    return findings


def _kubernetes_resource(path: str, kind: str, entries: list[_Entry]) -> list[Finding]:
    if kind == "NetworkPolicy":
        return _kubernetes_network_policy(path, entries)
    for entry in entries:
        if entry.opaque:
            continue
        if kind == "Secret" and entry.path == ("type",) and entry.value == "kubernetes.io/service-account-token":
            return [_finding(
                path, entry.line, "CFG-KUBE-LONG-LIVED-SA-TOKEN", "medium",
                "The manifest requests a legacy, long-lived service account token Secret.",
                "Use a projected bound token or a time-limited TokenRequest and revoke unused legacy tokens.",
            )]
        if kind == "Service" and entry.path == ("spec", "externalIPs", _LIST):
            try:
                address = ip_address(entry.value)
            except ValueError:
                continue
            if not (address.is_loopback or address.is_unspecified):
                return [_finding(
                    path, entry.line, "CFG-KUBE-SERVICE-EXTERNAL-IPS", "medium",
                    "A Service explicitly claims an external destination address.",
                    "Use a managed ingress or load balancer and limit who can assign external addresses.",
                )]
    return [
        _finding(path, entry.line, "CFG-KUBE-VALIDATION-FAIL-OPEN", "medium",
                 "A validating admission webhook explicitly allows admission to continue after a webhook error.",
                 "Use failurePolicy: Fail for required controls and make the webhook highly available.")
        for entry in entries if kind == "ValidatingWebhookConfiguration" and not entry.opaque
        and entry.path == ("webhooks", _LIST, "failurePolicy") and entry.value == "Ignore"
    ]


def _kubernetes_network_policy(path: str, entries: list[_Entry]) -> list[Finding]:
    if not any(item.path == ("spec", "podSelector") and re.fullmatch(r"\{\s*\}", item.raw)
               for item in entries):
        return []
    types = next((item for item in entries if item.path == ("spec", "policyTypes")), None)
    if types is None or types.raw in {"[]", "null", "~"}:
        directions = {"Ingress", "Egress"}
    elif types.opaque:
        value = re.fullmatch(r"\[\s*(['\"]?)(Ingress|Egress)\1\s*(?:,\s*(['\"]?)(Ingress|Egress)\3\s*)?\]", types.raw)
        directions = {value[2], value[4]} if value else set()
    else:
        directions = {item.value for item in entries if item.path == ("spec", "policyTypes", _LIST) and not item.opaque}
    findings = []
    for direction in ("Ingress", "Egress"):
        if direction not in directions:
            continue
        key = ("spec", direction.lower())
        rule = next((item for item in entries if
                     (item.path == (*key, _LIST) and re.fullmatch(r"\{\s*\}", item.raw)) or
                     (item.path == key and re.fullmatch(r"\[\s*\{\s*\}\s*\]", item.raw))), None)
        if rule is not None:
            findings.append(_finding(
                path, rule.line, "CFG-KUBE-NETPOL-ALLOW-ALL-" + direction.upper(), "medium",
                f"The NetworkPolicy explicitly allows all {direction.lower()} for every pod in its namespace.",
                "Replace the empty rule with explicit permitted peers and ports.",
            ))
    return findings


def _kubernetes_rbac(path: str, kind: str | None, entries: list[_Entry]) -> list[Finding]:
    if kind == "ClusterRoleBinding":
        role = {entry.path[-1]: entry.value for entry in entries
                if len(entry.path) == 2 and entry.path[0] == "roleRef" and not entry.opaque}
        if role != {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"}:
            return []
        subjects: dict[int, dict[str, _Entry]] = {}
        for entry in entries:
            if entry.path[:2] == ("subjects", _LIST) and len(entry.path) == 3 and not entry.opaque:
                subjects.setdefault(entry.list_items[0], {})[entry.path[-1]] = entry
        findings = []
        for subject in subjects.values():
            if not {"kind", "name"} <= subject.keys():
                continue
            account, name = subject["kind"].value, subject["name"]
            api_group = subject.get("apiGroup")
            expected_group = "" if account == "ServiceAccount" else "rbac.authorization.k8s.io"
            if api_group and api_group.value != expected_group:
                continue
            if account == "ServiceAccount" and not (subject.get("namespace") and subject["namespace"].value):
                continue
            check = _KUBE_ADMIN_SUBJECTS.get((account, name.value))
            if check:
                rule, message, fix = check
                findings.append(_finding(path, name.line, "CFG-KUBE-" + rule, "high", message, fix))
        return findings
    if kind != "ClusterRole":
        return []
    wildcards: dict[int, dict[str, int]] = {}
    constrained = set()
    for entry in entries:
        if len(entry.path) < 3 or entry.path[:2] != ("rules", _LIST):
            continue
        field = entry.path[2]
        if field == "resourceNames" and entry.raw not in {"", "[]", "null", "~"}:
            constrained.add(entry.list_items[0])
        if field not in {"apiGroups", "resources", "verbs"}:
            continue
        block_wildcard = entry.path[3:] == (_LIST,) and not entry.opaque and entry.raw in {"'*'", '"*"'}
        flow_wildcard = len(entry.path) == 3 and entry.raw in {"['*']", '["*"]'}
        if block_wildcard or flow_wildcard:
            wildcards.setdefault(entry.list_items[0], {})[field] = entry.line
    return [
        _finding(path, fields["verbs"], "CFG-KUBE-WILDCARD-CLUSTER-ROLE", "high",
                 "A ClusterRole grants all verbs on all resources in all API groups.",
                 "Enumerate required API groups, resources and verbs in narrowly scoped roles.")
        for rule, fields in wildcards.items() if len(fields) == 3 and rule not in constrained
    ]


def _workflow(path: str, entries: list[_Entry], *, composite: bool = False) -> list[Finding]:
    if composite and not any(entry.path == ("runs", "using") and entry.value == "composite"
                             and not entry.opaque for entry in entries):
        return []
    findings = []
    for entry in entries:
        if entry.opaque:
            continue
        option = entry.path
        job_key = not composite and len(option) == 3 and option[0] == "jobs"
        if not composite and (option == ("permissions",) or job_key and option[-1] == "permissions") and entry.value == "write-all":
            findings.append(_finding(
                path, entry.line, "CFG-GHA-WRITE-ALL", "high", "A workflow grants broad write permissions to its default token.",
                "List the minimum permissions required and restrict write access to individual jobs.",
            ))
        step_uses = (option == ("runs", "steps", _LIST, "uses") if composite else
                     len(option) == 5 and option[0] == "jobs" and option[2:] == ("steps", _LIST, "uses"))
        if not (step_uses or job_key and option[-1] == "uses"):
            continue
        value = entry.value
        if value.startswith(("./", "../", "${{")):
            continue
        if value.startswith("docker://"):
            pinned = bool(_DIGEST.search(value))
        elif re.fullmatch(r"[\w.-]+/[\w./-]+@[^\s]+", value):
            pinned = bool(_COMMIT.fullmatch(value.rsplit("@", 1)[1]))
        else:
            continue
        if not pinned:
            findings.append(_finding(
                path, entry.line, "CFG-GHA-MUTABLE-ACTION", "medium", "A workflow action or reusable workflow uses a mutable reference.",
                "Pin the action to its verified full commit SHA (or the Docker image to its digest).",
            ))
    return findings


def _docker_env_disables_node_tls(arguments: str, escape: str) -> bool:
    lexer = shlex(arguments, posix=True)
    lexer.commenters = ""
    lexer.whitespace_split = True
    lexer.escape = escape
    try:
        words = list(lexer)
    except ValueError:
        return False
    if not words:
        return False
    if "=" not in words[0]:
        return words == [_NODE_TLS, "0"]
    settings = {}
    for word in words:
        name, separator, value = word.partition("=")
        if not name or not separator:
            return False
        settings[name] = value
    return settings.get(_NODE_TLS) == "0"


def _dockerfile(path: str, text: str) -> list[Finding]:
    findings = []
    combined = ""
    first_line = 0
    final_user = None
    pending_heredocs: list[str] = []
    escape = "\\"
    inside_stage = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if pending_heredocs:
            if line == pending_heredocs[0]:
                pending_heredocs.pop(0)
            continue
        if line.startswith("#"):
            if lineno <= 5 and re.fullmatch(r"#\s*escape\s*=\s*[`\\]", line, re.IGNORECASE):
                escape = line[-1]
            continue
        if not line:
            continue
        if not combined:
            first_line = lineno
        if line.endswith(escape):
            combined += line[:-1] + " "
            continue
        parts = (combined + line).split(maxsplit=1)
        combined = ""
        if len(parts) != 2:
            continue
        name, arguments = parts[0].upper(), parts[1]
        if name == "FROM":
            final_user = None
            inside_stage = True
        elif name == "USER":
            final_user = (first_line, arguments)
        elif name == "ENV" and inside_stage and _docker_env_disables_node_tls(arguments, escape):
            findings.append(_node_tls_finding(path, first_line))
        elif name == "RUN":
            flags = re.match(r"(?:--\S+\s+)*", arguments).group()
            if "--security=insecure" in flags.split():
                findings.append(_finding(
                    path, first_line, "CFG-DOCKER-BUILD-UNSANDBOXED", "high", "A Dockerfile disables the build sandbox for an instruction.",
                    "Remove the insecure security mode and keep build steps inside the default sandbox.",
                ))
        if name in {"RUN", "COPY", "ADD"}:
            pending_heredocs = _HEREDOC.findall(arguments)
    if final_user and _ROOT.fullmatch(final_user[1]):
        findings.append(_finding(
            path, final_user[0], "CFG-DOCKER-EXPLICIT-ROOT", "medium", "A Dockerfile explicitly selects root in its final stage.",
            "Use a dedicated non-root runtime user; assign required file permissions when building the image.",
        ))
    return findings


def _sshd(path: str, text: str) -> list[Finding]:
    checks = {
        "permitrootlogin": ("yes", "CFG-SSH-ROOT-LOGIN", "high", "The SSH server config permits unrestricted direct root login.",
                            "Set PermitRootLogin no and use a named administrator account."),
        "permitemptypasswords": ("yes", "CFG-SSH-EMPTY-PASSWORD", "high", "The SSH server config permits empty passwords.",
                                 "Set PermitEmptyPasswords no and prefer key-based authentication."),
        "strictmodes": ("no", "CFG-SSH-STRICT-MODES-OFF", "medium", "The SSH server config disables ownership and permission checks.",
                        "Set StrictModes yes and repair ownership or permissions before reloading SSH."),
    }
    findings = []
    seen = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        parts = re.split(r"\s*=\s*|\s+", line.partition("#")[0].strip(), maxsplit=1)
        name = parts[0].lower()
        if name == "match":
            break
        if name not in checks or len(parts) != 2 or name in seen:
            continue
        seen.add(name)
        value, rule, severity, message, remediation = checks[name]
        if parts[1].lower().strip('"') == value:
            findings.append(_finding(path, lineno, rule, severity, message, remediation))
    return findings


_DOTENV_ASSIGN = re.compile(r"\s*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)")
_DOTENV_QUOTE_END = {'"': re.compile(r'(?:\\.|[^"\\])*"'), "'": re.compile(r"(?:\\.|[^'\\])*'")}
_PHP_INI_ASSIGN = re.compile(r'''\s*([A-Za-z_.]+)\s*=\s*(?:"([A-Za-z0-9]*)"|([A-Za-z0-9]*))\s*(?:;.*)?\Z''')


def _dotenv(path: str, text: str) -> list[Finding]:
    settings = {}
    continuing = None
    for lineno, line in enumerate(text.splitlines(), start=1):
        if continuing:
            if continuing.match(line):
                continuing = None
            continue
        match = _DOTENV_ASSIGN.fullmatch(line)
        if not match:
            continue
        name, raw = match.groups()
        if raw.startswith(("'", '"')):
            quote_end = _DOTENV_QUOTE_END[raw[0]]
            quoted = quote_end.match(raw, 1)
            value = ""
            if quoted:
                tail = raw[quoted.end():].strip()
                if not tail or tail.startswith("#"):
                    value = raw[1:quoted.end() - 1]
            else:
                continuing = quote_end
        else:
            value = raw.partition("#")[0].strip()
        if name in {"APP_ENV", "APP_DEBUG"}:
            settings[name] = (value.lower(), lineno)
    environment, _ = settings.get("APP_ENV", (None, 0))
    debug, lineno = settings.get("APP_DEBUG", (None, 0))
    if not continuing and environment in {"production", "prod"} and debug in {"true", "(true)", "1"}:
        return [_finding(path, lineno, "CFG-DOTENV-PRODUCTION-DEBUG", "high",
                         "This dotenv file declares a production environment with APP_DEBUG enabled.",
                         "Set APP_DEBUG=false and rebuild any cached production configuration.")]
    return []


def _php_ini(path: str, text: str, *, system: bool) -> list[Finding]:
    settings = {}
    conditional = False
    continuing = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        if continuing:
            continuing = not _DOTENV_QUOTE_END['"'].match(line)
            continue
        line = line.strip()
        if line.startswith("["):
            conditional = bool(re.match(r"\[\s*(?:path|host)\s*=", line, re.IGNORECASE))
        if conditional or not line or line.startswith((";", "[")):
            continue
        match = _PHP_INI_ASSIGN.fullmatch(line)
        if match:
            value = match[2] if match[2] is not None else match[3]
            settings[match[1]] = (value.lower(), lineno)
        elif "=" in line:
            name, value = line.split("=", 1)
            settings.pop(name.strip(), None)
            value = value.lstrip()
            continuing = value.startswith('"') and not _DOTENV_QUOTE_END['"'].match(value, 1)

    findings = []
    for name, unsafe_values, rule, message, remediation in (
        ("display_errors", {"1", "on", "yes", "true", "stdout"}, "CFG-PHP-DISPLAY-ERRORS",
         "This PHP configuration explicitly enables error display.", "Disable display_errors for web requests and keep error details in protected logs."),
        ("session.cookie_httponly", {"", "0", "off", "no", "false"}, "CFG-PHP-SESSION-COOKIE-JS-READABLE",
         "This PHP configuration explicitly permits scripts to read the native session cookie.",
         "Set session.cookie_httponly=On if the application uses native PHP sessions."),
    ):
        value, lineno = settings.get(name, (None, 0))
        if value in unsafe_values:
            findings.append(_finding(path, lineno, rule, "medium", message, remediation))
    if system:
        enabled = {"1", "on", "yes", "true"}
        include, lineno = settings.get("allow_url_include", (None, 0))
        fopen, _ = settings.get("allow_url_fopen", (None, 0))
        if include in enabled and fopen in enabled:
            findings.append(_finding(
                path, lineno, "CFG-PHP-URL-INCLUDE-ENABLED", "high",
                "This PHP configuration explicitly enables both settings needed for URL-aware includes.",
                "Disable allow_url_include and load executable code only from trusted deployment files.",
            ))
    return findings


def _flow_root_line(text: str) -> int | None:
    # The shared parser has no entry to mark opaque for a root flow mapping.
    root_pending = True
    for number, raw in enumerate(text.splitlines(), 1):
        content = raw.strip()
        if not content or content.startswith(("#", "%")):
            continue
        if raw == "---" or raw.startswith(("--- ", "---\t")):
            root_pending = True
            content = content[3:].lstrip()
            if not content or content.startswith("#"):
                continue
        if root_pending and content.startswith("{"):
            return number
        root_pending = False
    return None


def scan_config(path: str, text: str) -> list[Finding]:
    """Check explicit configuration settings, without loading or running the project."""
    filename = PurePosixPath(path.replace("\\", "/").lower())
    basename = filename.name
    if basename == "androidmanifest.xml":
        return scan_android(path, text)
    if basename in {".yarnrc.yml", "elasticsearch.yml"} and (line := _flow_root_line(text)) is not None:
        return [_finding(path, line, "SCAN.INPUT.INCOMPLETE", "medium",
                         "This YAML configuration uses a root flow mapping that could not be inspected.",
                         "Inspect the effective settings or provide a copy written as a block mapping.")]
    if basename in PACKAGE_FILES:
        return scan_package_config(path, text, _yaml_documents)
    if basename in SERVICE_FILES:
        return scan_service_config(path, text, _yaml_documents)
    if basename in {".env", ".env.prod", ".env.production"}:
        return _dotenv(path, text)
    if basename in {".user.ini", "php.ini", "php.ini-production"}:
        return _php_ini(path, text, system=basename != ".user.ini")
    if basename == "dockerfile" or basename.startswith("dockerfile.") or basename.endswith(".dockerfile"):
        return _dockerfile(path, text)
    if basename == "daemon.json":
        return scan_docker_daemon(path, text)
    if basename == "sshd_config" or (filename.parent.name == "sshd_config.d" and filename.suffix == ".conf"):
        return _sshd(path, text)
    yaml = filename.suffix in {".yml", ".yaml"}
    if not yaml and filename.suffix != ".properties":
        return []
    documents = _yaml_documents(text, keep_opaque=True) if yaml else []
    findings = scan_spring_config(path, text, lambda _: documents) if basename.startswith("application") else []
    if _COMPOSE.fullmatch(basename):
        handler = _compose
    elif filename.parent.parts[-2:] == (".github", "workflows"):
        handler = _workflow
    elif basename in {"action.yml", "action.yaml"}:
        handler = partial(_workflow, composite=True)
    else:
        handler = _kubernetes
    findings.extend(finding for document in documents for finding in handler(path, document))
    return findings
