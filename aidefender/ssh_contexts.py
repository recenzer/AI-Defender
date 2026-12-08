"""Bind multiple effective OpenSSH snapshots to the exact operator plan."""

from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
from ipaddress import ip_address
import json
import re

from .model import Finding
from .ssh_snapshot import check_ssh_snapshot

_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}\Z", re.ASCII)
_USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@$-]*(?:\\[A-Za-z0-9_][A-Za-z0-9_.@$-]*)?\Z", re.ASCII)
_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
_FIELDS = {"id", "user", "host", "addr", "laddr", "lport"}
_MAX_CONTEXTS = 8


def _invalid() -> ValueError:
    return ValueError("Invalid OpenSSH context evidence.")


def _ip(value) -> bool:
    if not isinstance(value, str) or not value.isascii() or len(value) > 45 or "%" in value:
        return False
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


def _host(value) -> bool:
    return isinstance(value, str) and len(value) <= 253 and (
        _ip(value) or all(_LABEL.fullmatch(label) for label in value.rstrip(".").split("."))
        and not value.endswith(".."))


def context_digests(contexts, platform) -> dict[str, str]:
    if platform not in ("windows", "unix") or not isinstance(contexts, list) or not 1 <= len(contexts) <= _MAX_CONTEXTS:
        raise _invalid()
    result = {}
    seen = set()
    for row in contexts:
        if not isinstance(row, dict) or set(row) not in (_FIELDS, _FIELDS | {"rdomain"}):
            raise _invalid()
        name, user, host, addr, laddr, lport = (row[key] for key in ("id", "user", "host", "addr", "laddr", "lport"))
        rdomain = row.get("rdomain")
        if (not isinstance(name, str) or not _ID.fullmatch(name) or name in result or
                not isinstance(user, str) or len(user) > 128 or not _USER.fullmatch(user) or
                not _host(host) or not _ip(addr) or not _ip(laddr) or type(lport) is not int or not 1 <= lport <= 65535 or
                ("rdomain" in row and (platform != "unix" or not isinstance(rdomain, str) or not _ID.fullmatch(rdomain)))):
            raise _invalid()
        descriptor = json.dumps([user, host, addr, laddr, lport, rdomain], separators=(",", ":")).encode("ascii")
        digest = sha256(descriptor).hexdigest()
        if digest in seen:
            raise _invalid()
        seen.add(digest)
        result[name] = digest
    return result


def check_ssh_contexts(data, contexts, platform) -> list[Finding]:
    required = context_digests(contexts, platform)
    if (not isinstance(data, dict) or set(data) != {"version", "platform", "contexts"} or
            type(data["version"]) is not int or data["version"] != 1 or data["platform"] != platform or
            not isinstance(data["contexts"], list) or len(data["contexts"]) != len(required)):
        raise _invalid()
    seen = set()
    findings = []
    for row in data["contexts"]:
        if not isinstance(row, dict) or set(row) != {"id", "digest", "settings"}:
            raise _invalid()
        name = row["id"]
        if not isinstance(name, str) or name in seen or name not in required or row["digest"] != required[name]:
            raise _invalid()
        seen.add(name)
        findings.extend(replace(item, path=f"ssh-contexts/{name}")
                        for item in check_ssh_snapshot(row["settings"], platform=platform))
    return findings
