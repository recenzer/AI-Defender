"""Read selected access-control changes from an offline Terraform AWS JSON plan.

This module checks planned settings, not live reachability or effective access.
It does not evaluate AWS routing, account/org overlays, IAM/bucket policy, the
contents of prefix lists, all resource types, or resources outside the change list.
"""

from __future__ import annotations

from ipaddress import ip_network
import re

from .model import Finding

_UNKNOWN = object()
_FORMAT = re.compile(r"1\.[0-9]+\Z")
_RESOURCE_COUNT = 20_000
_INGRESS_COUNT = 1024
_SOURCE_COUNT = 256
_AFTER_ACTIONS = {
    ("create",), ("update",), ("delete", "create"), ("create", "delete"), ("create", "forget"),
}
_OTHER_ACTIONS = {("no-op",), ("read",), ("delete",), ("forget",)}
_SECURITY_GROUPS = {"aws_security_group", "aws_default_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}
_S3_BLOCK = {"aws_s3_account_public_access_block", "aws_s3_bucket_public_access_block"}
_S3_ACL = {"aws_s3_bucket_acl", "aws_s3_bucket"}
_MANAGED = _SECURITY_GROUPS | _S3_BLOCK | _S3_ACL
_BLOCK_FIELDS = {
    "block_public_acls": "TF-S3-BLOCK-PUBLIC-ACLS-OFF",
    "ignore_public_acls": "TF-S3-IGNORE-PUBLIC-ACLS-OFF",
    "block_public_policy": "TF-S3-BLOCK-PUBLIC-POLICY-OFF",
    "restrict_public_buckets": "TF-S3-RESTRICT-PUBLIC-BUCKETS-OFF",
}


def _invalid() -> ValueError:
    return ValueError("Invalid or unsupported Terraform plan export.")


def _finding(rule: str, severity: str, line: int, message: str, remediation: str) -> Finding:
    return Finding(rule, severity, "terraform-plan", line, message, remediation)


def _gap(line: int) -> Finding:
    return _finding("TF-PLAN-UNRESOLVED", "medium", line,
                    "Relevant planned access settings for a supported resource are missing, unknown or not interpretable.",
                    "Resolve the missing configuration or obtain a complete plan before relying on this review.")


def _incomplete() -> Finding:
    return _finding("TF-PLAN-INCOMPLETE", "medium", 1,
                    "This plan does not establish a complete, successful resource change list.",
                    "Review an untruncated plan with no planning errors or deferred changes.")


def _value(data: dict, mask: dict, field: str):
    marker = mask.get(field, False)
    if marker is not None and type(marker) is not bool:
        return _UNKNOWN
    return _UNKNOWN if marker is True else data.get(field)


def _items(data: dict, mask: dict, field: str, cap: int) -> tuple[list[tuple[object, object]], bool]:
    values = data.get(field)
    markers = mask.get(field, False)
    if markers is True:
        return [], True
    if (values is not None and not isinstance(values, list)) or not isinstance(markers, (list, bool)):
        return [], True
    values = values or []
    markers = markers if isinstance(markers, list) else []
    count = max(len(values), len(markers))
    if count > cap:
        raise _invalid()
    return [(values[i] if i < len(values) else None,
             markers[i] if i < len(markers) else False) for i in range(count)], False


def _is_public_cidr(value: object, version: int) -> bool | None:
    if not isinstance(value, str) or not value or len(value) > 80 or "/" not in value:
        return None
    try:
        network = ip_network(value, strict=False)
    except ValueError:
        return None
    return network.prefixlen == 0 if network.version == version else None


def _source_scope(data: dict, mask: dict, modern: bool) -> bool | None:
    """True = explicit all-addresses CIDR, False = known not all, None = uncertain."""
    public = known = uncertain = False
    for version, key in ((4, "cidr_ipv4"), (6, "cidr_ipv6")) if modern else ((4, "cidr_blocks"), (6, "ipv6_cidr_blocks")):
        if modern:
            value = _value(data, mask, key)
            values, gaps = ([(value, False)] if value is not None else []), False
        else:
            values, gaps = _items(data, mask, key, _SOURCE_COUNT)
        uncertain |= gaps
        for value, marker in values:
            result = _is_public_cidr(value, version) if marker is False else None
            if result is None:
                uncertain = True
            else:
                known = True
                public |= result

    # A reference to a security group is not an all-addresses CIDR. Prefix lists can
    # contain ranges not present in the JSON record, so this rule does not resolve them.
    for key in ("referenced_security_group_id", "source_security_group_id", "self", "prefix_list_id"):
        value = _value(data, mask, key)
        if value is None or value is False:
            continue
        valid = value is True if key == "self" else isinstance(value, str) and bool(value)
        if value is _UNKNOWN or key == "prefix_list_id" or not valid:
            uncertain = True
        else:
            known = True
    for key in ("security_groups", "prefix_list_ids"):
        entries, gaps = _items(data, mask, key, _SOURCE_COUNT)
        uncertain |= gaps
        for value, marker in entries:
            if key == "prefix_list_ids" or marker is not False or not isinstance(value, str) or not value:
                uncertain = True
            else:
                known = True
    if public:
        return True
    return False if known and not uncertain else None


def _admin_ports(data: dict, mask: dict, modern: bool) -> set[int] | None:
    value = _value(data, mask, "ip_protocol" if modern else "protocol")
    if not isinstance(value, str) and type(value) is not int:
        return None
    protocol = str(value).strip().lower()
    if re.fullmatch(r"[0-9]{1,3}", protocol):
        protocol = str(int(protocol))
    if protocol in {"-1", "all"}:
        return {22, 3389}
    if protocol not in {"tcp", "udp", "6", "17"}:
        if protocol in {"icmp", "icmpv6", "sctp"} or re.fullmatch(r"[0-9]{1,3}", protocol) and int(protocol) <= 255:
            return set()
        return None
    start = _value(data, mask, "from_port")
    end = _value(data, mask, "to_port")
    if type(start) is not int or type(end) is not int or not 0 <= start <= end <= 65535:
        return None
    return {port for port in (22, 3389) if start <= port <= end}


def _rule(data: dict, mask: dict, modern: bool) -> tuple[set[int], bool]:
    ports = _admin_ports(data, mask, modern)
    if ports == set():
        return set(), False
    scope = _source_scope(data, mask, modern)
    if scope is False:
        return set(), False
    if ports is None or scope is None:
        return set(), True
    return ports, False


def _security_group(kind: str, data: dict, mask: dict, line: int) -> list[Finding]:
    unresolved = False
    ports = set()
    if kind in {"aws_security_group", "aws_default_security_group"}:
        rules, unresolved = _items(data, mask, "ingress", _INGRESS_COUNT)
        unresolved |= data.get("ingress") is None and not rules
        for rule, rule_mask in rules:
            if not isinstance(rule, dict) or rule_mask is not False and not isinstance(rule_mask, dict):
                unresolved = True
                continue
            checked, gap = _rule(rule, rule_mask or {}, False)
            ports.update(checked)
            unresolved |= gap
    else:
        if kind == "aws_security_group_rule":
            direction = _value(data, mask, "type")
            if direction == "egress":
                return []
            if direction != "ingress":
                return [_gap(line)]
        ports, unresolved = _rule(data, mask, kind == "aws_vpc_security_group_ingress_rule")

    findings = []
    for port, rule, protocol_name in ((22, "TF-AWS-SSH-PUBLIC", "SSH"), (3389, "TF-AWS-RDP-PUBLIC", "RDP")):
        if port in ports:
            findings.append(_finding(rule, "high", line,
                                     f"Planned security group ingress allows all IPv4 or IPv6 addresses to send traffic to the {protocol_name} service port.",
                                     "Limit remote administration to approved source networks or managed private access."))
    if unresolved:
        findings.append(_gap(line))
    return findings


def _s3_block(data: dict, mask: dict, line: int) -> list[Finding]:
    findings = []
    for name, rule in _BLOCK_FIELDS.items():
        flag = _value(data, mask, name)
        if flag is False:
            findings.append(_finding(rule, "medium", line,
                                     f"The planned S3 Public Access Block explicitly disables its {name} safeguard.",
                                     "Keep public access protections enabled unless a reviewed exception requires otherwise; this flag alone does not grant public access."))
        elif flag is not True:
            if not any(item.rule == "TF-PLAN-UNRESOLVED" for item in findings):
                findings.append(_gap(line))
    return findings


def _s3_acl(kind: str, data: dict, mask: dict, line: int) -> list[Finding]:
    acl = _value(data, mask, "acl")
    if isinstance(acl, str) and acl in {"public-read", "public-read-write"}:
        return [_finding("TF-S3-PUBLIC-CANNED-ACL", "high", line,
                         "The plan requests a canned S3 ACL granting public access.",
                         "Remove the public ACL, verify bucket ownership controls, and keep public access protections enabled.")]
    if acl is _UNKNOWN or acl is not None and not isinstance(acl, str) or acl is None and kind == "aws_s3_bucket_acl":
        return [_gap(line)]
    return []


def _actions(change: dict) -> tuple[str, ...]:
    actions = change.get("actions")
    if not isinstance(actions, list) or not 1 <= len(actions) <= 2 or any(
        not isinstance(item, str) or len(item) > 32 for item in actions
    ):
        raise _invalid()
    return tuple(actions)


def _check_change(resource: dict, line: int) -> list[Finding]:
    if not isinstance(resource, dict):
        raise _invalid()
    kind, mode = resource.get("type"), resource.get("mode")
    if not isinstance(kind, str) or not kind or not isinstance(mode, str):
        raise _invalid()
    if mode != "managed" or kind not in _MANAGED:
        return []
    provider = resource.get("provider_name")
    if provider is not None and provider != "registry.terraform.io/hashicorp/aws":
        return [_gap(line)]
    change = resource.get("change")
    if not isinstance(change, dict):
        raise _invalid()
    actions = _actions(change)
    if actions == ("delete",) and kind in _S3_BLOCK:
        return [_finding("TF-S3-ACCESS-BLOCK-DELETE", "medium", line,
                         "The plan deletes an S3 Public Access Block configuration.",
                         "Keep the safeguard or verify protective policy remains enforced at another scope before deletion.")]
    if actions in _OTHER_ACTIONS:
        return []
    if actions not in _AFTER_ACTIONS:
        return [_gap(line)]
    data = change.get("after")
    mask = change.get("after_unknown", {})
    if not isinstance(data, dict) or not isinstance(mask, dict):
        return [_gap(line)]
    if kind in _SECURITY_GROUPS:
        return _security_group(kind, data, mask, line)
    if kind in _S3_BLOCK:
        return _s3_block(data, mask, line)
    return _s3_acl(kind, data, mask, line)


def check_terraform_plan(data: dict) -> list[Finding]:
    """Check selected managed AWS changes from one Terraform plan export."""
    if not isinstance(data, dict):
        raise _invalid()
    version = data.get("format_version")
    if not isinstance(version, str) or len(version) > 24 or not _FORMAT.fullmatch(version):
        raise _invalid()
    for field in ("complete", "errored"):
        if field in data and type(data[field]) is not bool:
            raise _invalid()
    deferred = data.get("deferred_changes", [])
    if not isinstance(deferred, list):
        raise _invalid()
    if "resource_changes" not in data:
        if not any(key in data for key in ("planned_values", "configuration", "errored")):
            raise _invalid()
        return [_incomplete()]
    changes = data["resource_changes"]
    if not isinstance(changes, list) or len(changes) > _RESOURCE_COUNT:
        raise _invalid()
    findings = [_incomplete()] if data.get("errored") is True or data.get("complete") is False or deferred else []
    for line, resource in enumerate(changes, start=1):
        findings.extend(_check_change(resource, line))
    return findings
