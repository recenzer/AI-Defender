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
        if not fields or fields[0].lower() not in {"bind", "protected-mode", "port", "tls-port", "tls-auth-clients"}:
            continue
        key = fields[0].lower()
        try:
            values = shlex.split(fields[1]) if len(fields) == 2 else []
        except ValueError:
            values = []
        if not values or (key != "bind" and len(values) != 1):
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
    return results


def _elastic(path, docs):
    candidates = []
    for doc in docs:
        for entry in doc:
            key = ".".join(entry.path)
            if entry.opaque and key in _ELASTIC_SECURITY:
                return [_gap(path, entry.line)]
            if key == "xpack.security.enabled":
                candidates.append(entry)
    if not candidates:
        return []
    if len(docs) != 1 or len(candidates) != 1 or candidates[0].value not in ("true", "false"):
        return [_gap(path, candidates[0].line)]
    if candidates[0].value == "false":
        return [Finding(
            "CFG-ELASTIC-SECURITY-OFF", "high", path, candidates[0].line,
            "Elasticsearch explicitly disables its built-in security features.",
            "Enable xpack.security.enabled and configure authentication, authorization and TLS for the cluster.",
        )]
    return []


def scan_service_config(path, text, parse_yaml):
    name = PurePosixPath(path.replace("\\", "/").lower()).name
    if name == "elasticsearch.yml":
        return _elastic(path, parse_yaml(text, keep_opaque=True))
    try:
        return {"pg_hba.conf": _postgres, "redis.conf": _redis, "grafana.ini": _grafana}[name](path, text)
    except (ValueError, configparser.Error, RecursionError):
        return [_gap(path)]
