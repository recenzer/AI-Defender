"""Review a saved English `ufw status verbose` observation."""

import re
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_network

from .model import Finding


_PATH = "ufw-snapshot"
_MAX_CHARS = 1024 * 1024
_MAX_LINES = 4096
_MAX_LINE = 8192
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_DEFAULT = re.compile(r"(allow|deny|reject) \(incoming\), (?:allow|deny|reject) \(outgoing\), "
                      r"(?:allow|deny|reject|disabled) \(routed\)")
_ALLOW_DEFAULT = re.compile(r"allow \(incoming\)(?:,|$)")
_HEADING = re.compile(r"To[ \t]{2,}Action[ \t]{2,}From")
_DIVIDER = re.compile(r"--[ \t]{2,}------[ \t]{2,}----")
_ACTION = re.compile(r"(?<![ \t])[ \t]+(ALLOW|DENY|REJECT|LIMIT)(?: (IN|OUT|FWD))?(?=[ \t]{2,})")
_PROFILE = re.compile(r" \((?!v6\))[A-Za-z0-9][A-Za-z0-9 ._/+-]{0,79}( \(v6\))?\)(?= |$)")
_RANGE = re.compile(r"([0-9]{1,5})(?::([0-9]{1,5}))?")
_INTERFACE = re.compile(r"[A-Za-z0-9_.:@+-]{1,32}")
_ADMIN_PORTS = {22: "SSH", 2375: "the Docker API", 3389: "RDP", 5900: "VNC", 6443: "the Kubernetes API"}


@dataclass(frozen=True, slots=True)
class _Endpoint:
    network: IPv4Network | IPv6Network | None
    port: str
    interface: str
    marked_ipv6: bool
    protocol: str = ""


def _endpoint(field: str) -> _Endpoint:
    field = _PROFILE.sub(lambda match: match[1] or "", field)
    parts = field.split()
    marks = parts.count("(v6)")
    if marks > 1:
        raise ValueError
    if marks:
        parts.remove("(v6)")
    interface = ""
    if len(parts) >= 3 and parts[-2] == "on" and _INTERFACE.fullmatch(parts[-1]):
        interface = parts.pop()
        parts.pop()
    if not parts or "on" in parts:
        raise ValueError
    address = parts[0]
    protocol = ""
    if address.endswith(("/tcp", "/udp")):
        address, protocol = address.rsplit("/", 1)
    if address == "Anywhere":
        address = "::/0" if marks else "0.0.0.0/0"
    try:
        network = ip_network(address, strict=False)
    except ValueError:
        return _Endpoint(None, " ".join(parts), interface, bool(marks))
    if marks and network.version != 6:
        raise ValueError
    return _Endpoint(network, " ".join(parts[1:]), interface, bool(marks), protocol)


def _ports(value: str) -> tuple[str, list[tuple[int, int]]]:
    if value == "OpenSSH":
        return "tcp", [(22, 22)]
    ports, separator, protocol = value.partition("/")
    if separator and protocol not in {"tcp", "udp"}:
        raise ValueError
    entries = ports.split(",")
    if len(entries) > 32:
        raise ValueError
    ranges = []
    for entry in entries:
        match = _RANGE.fullmatch(entry)
        if match is None:
            raise ValueError
        start = int(match[1])
        end = int(match[2]) if match[2] is not None else start
        if not 1 <= start <= end <= 65535:
            raise ValueError
        ranges.append((start, end))
    return protocol, ranges


def _broad_target(destination: str, origin: str) -> str | None:
    source = _endpoint(origin)
    if source.interface == "lo":
        return None
    if source.port:
        _ports(source.port)
        return None  # The source has an explicit port or profile restriction.
    if source.network is None:
        raise ValueError
    if source.network.prefixlen:
        return None

    target = _endpoint(destination)
    if target.interface == "lo" or (target.network and target.network.network_address.is_loopback and
                                    target.network.broadcast_address.is_loopback):
        return None
    if target.network is not None and target.network.version != source.network.version:
        raise ValueError
    if target.marked_ipv6 and source.network.version != 6:
        raise ValueError
    if "udp" in {source.protocol, target.protocol}:
        return None
    if not target.port:
        return "all destination ports"
    protocol, ranges = _ports(target.port)
    if protocol == "udp":
        return None
    labels = [service for port, service in _ADMIN_PORTS.items() if any(lo <= port <= hi for lo, hi in ranges)]
    return ", ".join(labels) if labels else None


def _finding(rule: str, level: str, line: int, message: str, remediation: str) -> Finding:
    return Finding(rule, level, _PATH, line, message, remediation)


def check_ufw_snapshot(text: str) -> list[Finding]:
    """Return scoped findings without reprinting addresses or comments."""
    if not isinstance(text, str) or len(text) > _MAX_CHARS:
        raise ValueError("unsupported UFW snapshot")
    lines = text.removeprefix("\ufeff").split("\n")
    if len(lines) > _MAX_LINES:
        raise ValueError("unsupported UFW snapshot")
    findings = []
    seen = set()
    status = None
    has_default = False
    table = 0
    gap = None
    for line, raw in enumerate(lines, start=1):
        raw = raw.removesuffix("\r")
        if len(raw) > _MAX_LINE or _CONTROL.search(raw):
            gap = gap or line
            continue
        row = raw.strip(" \t")
        if not row:
            continue
        key, separator, value = row.partition(": ")
        if separator and key in {"Status", "Default", "Logging", "New profiles"}:
            if key in seen or table:
                gap = gap or line
            seen.add(key)
            if key == "Status":
                if value not in {"active", "inactive"}:
                    gap = gap or line
                    continue
                status = value
                if value == "inactive":
                    findings.append(_finding("UFW-INACTIVE", "medium", line,
                        "UFW reports that it is inactive.", "Confirm which firewall enforces the host's network policy."))
            elif key == "Logging" and status == "active" and value == "off":
                findings.append(_finding("UFW-LOGGING-OFF", "low", line,
                    "UFW packet logging is disabled while UFW is active.",
                    "Enable appropriate logging or verify that dropped traffic is observable through another approved source."))
            elif key == "Default":
                has_default = _DEFAULT.fullmatch(value) is not None
                if not has_default:
                    gap = gap or line
                if _ALLOW_DEFAULT.match(value):
                    findings.append(_finding("UFW-DEFAULT-INBOUND-ALLOW", "high", line,
                        "UFW's default incoming policy allows traffic.",
                        "Use a restrictive incoming default and explicitly allow required traffic."))
                if status == "active" and has_default and value.endswith(", allow (routed)"):
                    findings.append(_finding("UFW-DEFAULT-ROUTED-ALLOW", "medium", line,
                        "UFW's default routed policy allows forwarding when forwarding is enabled.",
                        "Use a restrictive routed default and add explicit forwarding rules for required traffic."))
            continue

        if _HEADING.fullmatch(row):
            if table:
                gap = gap or line
            table = 1
            continue
        if _DIVIDER.fullmatch(row):
            if table != 1:
                gap = gap or line
            table = 2
            continue

        content = row.partition(" #")[0].rstrip(" \t")
        actions = tuple(_ACTION.finditer(content))
        match = actions[0] if len(actions) == 1 else None
        if match is None or not table or status != "active":
            gap = gap or line
        else:
            table = 3
        if match is None or match[1] != "ALLOW" or match[2] not in {None, "IN"}:
            continue
        try:
            source = content[match.end():].strip().removesuffix(" (log-all)").removesuffix(" (log)").rstrip()
            service = _broad_target(content[:match.start()], source)
        except ValueError:
            gap = gap or line
            continue
        if service:
            findings.append(_finding("UFW-BROAD-ADMIN-ALLOW", "medium", line,
                f"A UFW inbound allow rule permits any source for {service}.",
                "Review the rule and restrict administration to approved sources where practical."))

    if (status is None or (status == "active" and (not has_default or table in {1, 2} or
                                                   not {"Logging", "New profiles"} <= seen)) or
            (status == "inactive" and (table or seen - {"Status"}))):
        gap = gap or 1
    if gap:
        findings.append(_finding("UFW-SNAPSHOT-INCOMPLETE", "medium", gap,
            "One or more selected UFW settings could not be assessed.",
            "Capture complete English output from LC_ALL=C ufw status verbose and review unsupported entries."))
    return findings
