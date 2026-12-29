"""Inspect explicit datastore and monitoring policies, without resolving other files."""

import configparser
from ipaddress import ip_network
from pathlib import PurePosixPath
import re
import shlex

from .model import Finding


SERVICE_FILES = {"pg_hba.conf", "redis.conf", "grafana.ini", "elasticsearch.yml"}
_PG_QUOTED = re.compile(r'"((?:[^"]|"")*)"')
_PG_TOKEN = r'(?:[^ \t\r#",]+|"(?:[^"]|"")*")+'
_PG_FIELD = re.compile(rf'{_PG_TOKEN}(?:,[ \t\r]*{_PG_TOKEN})*')
_ELASTIC_SECURITY = ("xpack", "xpack.security", "xpack.security.enabled")
_ELASTIC_TRANSPORT_TLS = "xpack.security.transport.ssl.enabled"
_ELASTIC_TRANSPORT_VERIFY = "xpack.security.transport.ssl.verification_mode"
_ELASTIC_CHECK_KEYS = {"xpack.security.enabled", _ELASTIC_TRANSPORT_TLS, _ELASTIC_TRANSPORT_VERIFY, "discovery.type"}
_REDIS_SETTINGS = {
    "bind", "protected-mode", "port", "tls-port", "tls-auth-clients",
    "cluster-enabled", "tls-cluster", "tls-replication", "replicaof", "slaveof",
}


def _gap(path, line=1):
    return Finding("SCAN.INPUT.INCOMPLETE", "medium", path, line,
                   "A service configuration could not be inspected as a literal.",
                   "Validate this file with the service's configuration tools and check any included files.")


def _pg_records(text):
    parts = []
    for number, line in enumerate(text.splitlines(), 1):
        if not parts:
            start = number
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        parts.append(line)
        yield start, "".join(parts)
        parts.clear()
    if parts:
        yield start, None


def _pg_fields(record):
    if record is None or len(record) > 16_384:
        raise ValueError("Unsupported PostgreSQL record")
    fields = []
    remaining = record.lstrip(" \t\r")
    while remaining and not remaining.startswith("#") and len(fields) < 6:
        match = _PG_FIELD.match(remaining)
        if match is None or remaining[match.end():match.end() + 1] not in {"", " ", "\t", "\r", "#"}:
            raise ValueError("Unsupported PostgreSQL field")
        fields.append(match[0])
        remaining = remaining[match.end():].lstrip(" \t\r")
    return fields


def _pg_value(raw):
    return _PG_QUOTED.sub(lambda token: token[1].replace('""', '"'), raw)


def _postgres(path, text):
    results = []
    # Only assess broad, literal TCP rules. Earlier rules can narrow their effect.
    for number, record in _pg_records(text):
        try:
            fields = _pg_fields(record)
        except ValueError:
            results.append(_gap(path, number))
            continue
        if not fields or (kind := _pg_value(fields[0])) not in {"host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc"}:
            continue
        if len(fields) < 5:
            results.append(_gap(path, number))
            continue
        raw_address = fields[3]
        address, method = _pg_value(raw_address), _pg_value(fields[4])
        if address == "all" and raw_address.startswith('"'):
            # A quoted keyword names a literal host rather than the wildcard.
            continue
        if address != "all":
            try:
                if "/" not in address:
                    # An address with a separate netmask is a six-field record.
                    if len(fields) < 6:
                        continue
                    network = ip_network(f"{address}/{method}", strict=False)
                    method = _pg_value(fields[5])
                else:
                    network = ip_network(address, strict=False)
            except ValueError:
                continue
            if network.is_loopback:
                continue
        if method == "trust":
            results.append(Finding(
                "CFG-POSTGRES-REMOTE-TRUST", "high", path, number,
                "This PostgreSQL rule permits a non-loopback client to authenticate without proof of identity if matched.",
                "Restrict the client range and require SCRAM or verified client certificates. Review rule order.",
            ))
        elif method == "password" and kind in {"host", "hostnossl", "hostnogssenc"}:
            results.append(Finding(
                "CFG-POSTGRES-PASSWORD-WITHOUT-TLS", "high", path, number,
                "A remote PostgreSQL rule accepts clear-text password authentication without requiring TLS.",
                "Require a verified TLS connection and use scram-sha-256 authentication.",
            ))
    return results


def _redis(path, text):
    settings = {}
    results = []
    for line, raw in enumerate(text.splitlines(), 1):
        fields = raw.strip().split(None, 1)
        if not fields or fields[0].lower() not in _REDIS_SETTINGS:
            continue
        key = fields[0].lower()
        if key == "slaveof":
            key = "replicaof"
        try:
            values = shlex.split(fields[1]) if len(fields) == 2 else []
        except ValueError:
            values = []
        expected = 2 if key == "replicaof" else 1
        if not values or (key != "bind" and len(values) != expected):
            results.append(_gap(path, line))
            settings.pop(key, None)
            continue
        settings[key] = (line, values)
    bind = settings.get("bind", (None, []))[1]
    protected, mode = settings.get("protected-mode", (None, []))
    tls_line, tls = settings.get("tls-auth-clients", (None, []))
    if mode and mode[0].lower() not in {"yes", "no"}:
        results.append(_gap(path, protected))
    if tls and tls[0].lower() not in {"yes", "no", "optional"}:
        results.append(_gap(path, tls_line))
    ports = {}
    for key, default in (("port", 6379), ("tls-port", 0)):
        number, raw = settings.get(key, (1, [str(default)]))
        if not raw[0].isascii() or not raw[0].isdigit() or len(raw[0]) > 5 or int(raw[0]) > 65535:
            results.append(_gap(path, number))
        else:
            ports[key] = int(raw[0])
    if (mode and mode[0].lower() == "no" and any(ports.values()) and
            any(address.removeprefix("-") in {"0.0.0.0", "::", "*"} for address in bind)):
        results.append(Finding(
            "CFG-REDIS-WILDCARD-UNPROTECTED", "high", path, protected,
            "Redis disables protected mode while binding to a wildcard address.",
            "Limit listeners to required interfaces, enable protected mode and verify ACLs and network restrictions.",
        ))
    if ports.get("tls-port") and tls and tls[0].lower() in {"no", "optional"}:
        results.append(Finding(
            "CFG-REDIS-CLIENT-CERT-OPTIONAL", "medium", path, tls_line,
            "The Redis TLS listener accepts clients without a certificate.",
            "Require client certificates where mutual TLS is intended, or verify another strong client authentication method.",
        ))
    if ports.get("tls-port"):
        if "port" in settings and ports.get("port") and any(
            address.removeprefix("-") in {"0.0.0.0", "::", "*"} for address in bind
        ):
            results.append(Finding(
                "CFG-REDIS-PARALLEL-PLAINTEXT-LISTENER", "medium", path, settings["port"][0],
                "Redis enables TLS alongside an explicit plaintext port on a wildcard address.",
                "Set port 0 for TLS-only clients and bind only to required interfaces.",
            ))
        cluster = settings.get("cluster-enabled", (0, [""]))[1][0].lower()
        peer = settings.get("replicaof", (0, ["", ""]))[1]
        for key, active, rule, message, fix in (
            ("tls-cluster", cluster == "yes", "CLUSTER-PLAINTEXT",
             "Redis Cluster explicitly disables TLS for traffic between cluster nodes.",
             "Configure certificates on all nodes and enable tls-cluster."),
            ("tls-replication", peer != ["", ""] and [part.lower() for part in peer] != ["no", "one"],
             "REPLICATION-PLAINTEXT", "Redis explicitly disables TLS for its outgoing replication connection.",
             "Configure certificate trust and enable tls-replication for the replica."),
        ):
            line, option = settings.get(key, (0, [""]))
            if active and option[0].lower() == "no":
                results.append(Finding("CFG-REDIS-" + rule, "medium", path, line, message, fix))
    return results


def _grafana(path, text):
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#", ";"))
    parser.read_string(text)
    results = []
    # Section-level checks use the whole file rather than guess a duplicate spelling.
    def setting(section, name, default=""):
        return parser.get(section, name, fallback=default).strip().lower()

    if (setting("auth.anonymous", "enabled") == "true" and
            setting("auth.anonymous", "org_role") in {"admin", "editor"}):
        results.append(Finding(
            "CFG-GRAFANA-ANONYMOUS-WRITE", "high", path, 1,
            "Grafana assigns an editing or administrative role to anonymous visitors.",
            "Disable anonymous access or limit it to Viewer and review what those visitors can read.",
        ))
    if (setting("users", "allow_sign_up") == "true" and setting("users", "auto_assign_org", "true") == "true"
            and setting("users", "auto_assign_org_role") == "admin"):
        results.append(Finding(
            "CFG-GRAFANA-SIGNUP-ADMIN", "high", path, 1,
            "Grafana enables sign-up and assigns new users the organization administrator role by default.",
            "Use a restricted default role, require explicit elevation and review sign-up access.",
        ))
    if setting("panels", "disable_sanitize_html") == "true":
        results.append(Finding(
            "CFG-GRAFANA-HTML-SANITIZER-OFF", "high", path, 1,
            "Grafana disables HTML sanitization in text panels.",
            "Restore HTML sanitization and review who can edit dashboards.",
        ))
    if setting("auth.proxy", "enabled") == "true" and not setting("auth.proxy", "whitelist"):
        results.append(Finding(
            "CFG-GRAFANA-AUTH-PROXY-NO-ALLOWLIST", "medium", path, 1,
            "Grafana accepts authentication proxy headers without an application-side source allowlist.",
            "Allowlist the trusted proxy and ensure it replaces client-supplied identity headers.",
        ))
    if (setting("auth.generic_oauth", "enabled") == "true"
            and setting("auth.generic_oauth", "tls_skip_verify_insecure") == "true"):
        results.append(Finding(
            "CFG-GRAFANA-OAUTH-TLS-VERIFY-OFF", "high", path, 1,
            "Grafana skips certificate verification for its enabled generic OAuth provider.",
            "Enable TLS verification and configure trust for the provider's certificate authority.",
        ))
    return results


def _elastic(path, docs):
    settings = {}
    results = []
    for doc in docs:
        for entry in doc:
            key = ".".join(entry.path)
            if entry.opaque and key in _ELASTIC_SECURITY:
                return [_gap(path, entry.line)]
            if key not in _ELASTIC_CHECK_KEYS:
                continue
            if len(docs) != 1 or key in settings or entry.opaque:
                return [_gap(path, entry.line)]
            settings[key] = entry
    security = settings.get("xpack.security.enabled")
    if security and security.value not in {"true", "false"}:
        return [_gap(path, security.line)]
    if security and security.value == "false":
        return [Finding(
            "CFG-ELASTIC-SECURITY-OFF", "high", path, security.line,
            "Elasticsearch explicitly disables its built-in security features.",
            "Enable xpack.security.enabled and configure authentication, authorization and TLS for the cluster.",
        )]
    transport = settings.get(_ELASTIC_TRANSPORT_TLS)
    if transport is None:
        return []
    if transport.value not in {"true", "false"}:
        return [_gap(path, transport.line)]
    verification = settings.get(_ELASTIC_TRANSPORT_VERIFY)
    discovery = settings.get("discovery.type")
    if transport.value == "true" and verification and verification.value == "none":
        results.append(Finding(
            "CFG-ELASTIC-TRANSPORT-VERIFY-OFF", "high", path, verification.line,
            "Elasticsearch enables inter-node TLS but disables peer certificate verification.",
            "Enable certificate verification and configure trust for authorized nodes.",
        ))
    if transport.value == "false" and security and discovery and discovery.value == "multi-node":
        results.append(Finding(
            "CFG-ELASTIC-TRANSPORT-TLS-OFF", "high", path, transport.line,
            "Elasticsearch explicitly disables inter-node TLS in a multi-node security configuration.",
            "Enable transport TLS with trusted certificates on all cluster nodes.",
        ))
    return results


def scan_service_config(path, text, parse_yaml):
    name = PurePosixPath(path.replace("\\", "/").lower()).name
    if name == "elasticsearch.yml":
        return _elastic(path, parse_yaml(text, keep_opaque=True))
    try:
        return {"pg_hba.conf": _postgres, "redis.conf": _redis, "grafana.ini": _grafana}[name](path, text)
    except (ValueError, configparser.Error, RecursionError):
        return [_gap(path)]
