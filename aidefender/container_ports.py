"""Classify literal host publishes for a small set of sensitive TCP ports."""

from ipaddress import ip_address


# The port number is a convention, not a way to identify the running process.
# Put the most important convention first for mappings that cover a range.
_SERVICES = (
    (2375, "high", "Docker API"),
    (3306, "medium", "MySQL"),
    (5432, "medium", "PostgreSQL"),
    (6379, "medium", "Redis"),
    (27017, "medium", "MongoDB"),
)


def exposed_service(first_port: int, last_port: int, protocol: str, host: str | None) -> tuple[str, str] | None:
    """Return the highest-priority service convention spanned by a publish."""
    if protocol != "tcp" or not 1 <= first_port <= last_port <= 65535:
        return None
    if host:
        address_text = host[1:-1] if host.startswith("[") and host.endswith("]") else host
        try:
            address = ip_address(address_text)
        except ValueError:
            return None
        if (getattr(address, "ipv4_mapped", None) or address).is_loopback:
            return None
    return next(((severity, service) for port, severity, service in _SERVICES if first_port <= port <= last_port), None)
