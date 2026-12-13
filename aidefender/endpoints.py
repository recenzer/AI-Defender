"""Classify literal endpoint configuration without making network requests."""

from ipaddress import ip_address
import re
from urllib.parse import urlsplit


_WHATWG_NUMBER = re.compile(r"(?:[0-9]+|0x[0-9a-f]*)", re.IGNORECASE | re.ASCII)


def loopback(host: str) -> bool:
    host = host.casefold().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ip_address(host)
    except ValueError:
        return False
    return (getattr(address, "ipv4_mapped", None) or address).is_loopback


def remote_http(url: str, *, whatwg: bool = False) -> bool:
    if (not isinstance(url, str) or not url or len(url) > 8192 or "\\" in url
            or any(not c.isprintable() or c.isspace() for c in url)):
        raise ValueError("Invalid endpoint")
    parsed = urlsplit(url)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.port == 0
            or any(c in parsed.hostname for c in "$%{}")):
        raise ValueError("Unresolved endpoint")
    if whatwg:
        host = parsed.hostname.removesuffix(".")
        if _WHATWG_NUMBER.fullmatch(host.rsplit(".", 1)[-1]):
            # WHATWG also interprets shorthand, hexadecimal and octal IPv4
            # forms. An unrecognized numeric spelling cannot establish scope.
            ip_address(host)
    return parsed.scheme == "http" and not loopback(parsed.hostname)
