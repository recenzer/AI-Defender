"""Check literal Docker Engine listener settings in saved daemon.json files."""

from ipaddress import IPv6Address, ip_address
import json
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from .model import Finding


_DOCKER_KEYS = frozenset({"tlsverify", "tlscacert", "tlscert", "tlskey", "data-root",
                          "registry-mirrors", "insecure-registries", "userns-remap",
                          "authorization-plugins", "default-address-pools", "live-restore"})
_DOCKER_SOCKET_HOSTS = frozenset({"unix:///var/run/docker.sock", "unix:///run/docker.sock",
                                  "npipe:////./pipe/docker_engine"})


def _reject_constant(_value: str):
    raise ValueError("Invalid JSON constant")


def _remote_tcp_listener(value: str) -> bool:
    value = value.strip()
    if not value.startswith("tcp://") or any(char.isspace() or not char.isprintable() for char in value):
        return False
    try:
        listener = urlsplit(value)
        host = listener.hostname
        if (not host or listener.username is not None or listener.path or listener.query or listener.fragment
                or listener.port == 0 or "%" in host):
            return False
        address = ip_address(host)
    except ValueError:
        return False
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return not address.is_loopback


def scan_docker_daemon(path: str, text: str) -> list[Finding]:
    """Report a non-loopback TCP API request without configured client TLS authentication."""
    filename = PurePosixPath(path.replace("\\", "/").lower())
    if filename.name != "daemon.json":
        return []
    in_docker_dir = filename.parent.name == "docker" or filename.parent.parts[-2:] == ("docker", "config")
    try:
        data = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    hosts = data.get("hosts")
    if not isinstance(hosts, list) or not all(isinstance(host, str) for host in hosts):
        return []
    if not in_docker_dir and not (_DOCKER_KEYS.intersection(data) or _DOCKER_SOCKET_HOSTS.intersection(hosts)):
        return []
    if any(field in data and type(data[field]) is not bool for field in ("tls", "tlsverify")):
        return []
    # Moby inherits client verification from tls when tlsverify is absent.
    if data.get("tlsverify", data.get("tls", False)) or not any(_remote_tcp_listener(host) for host in hosts):
        return []
    # The finding covers the daemon's listener and TLS settings as a whole.
    return [Finding(
        "CFG-DOCKER-DAEMON-TCP-WITHOUT-CLIENT-TLS", "high", path, 1,
        "This Docker Engine configuration requests a non-loopback TCP API listener without client certificate verification.",
        "Use the local Docker socket or require TLS client certificate verification for remote TCP access.",
    )]
