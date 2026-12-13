"""Check literal Spring Boot web and Actuator settings within one document."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Protocol

from .model import Finding


_FILE = re.compile(r"application(?:-[a-zA-Z0-9_.-]+)?\.(?:properties|ya?ml)")
_MAX_CHARS = 1024 * 1024
_MAX_LINES = 8192
_MAX_YAML_INDENT = 128
_UNSUPPORTED_YAML_KEY = re.compile(r" *(?:<<\s*:|\?(?:\s|$)|['\"])")
_PROPERTY_KEY = re.compile(r"(?:\\.|[^\\=: \t\f])+")
_PROPERTY_ESCAPE = re.compile(r"\\(u[0-9a-fA-F]{4}|.)")
_PROPERTY_INDEX = re.compile(r"\[([0-9]{1,4})\]")
_PROPERTY_WS = " \t\f"
_PORT = re.compile(r"[+-]?[0-9]{1,5}")
_ENDPOINT = re.compile(r"[a-z.][a-zA-Z0-9.]*")

_INCLUDE = "management.endpoints.web.exposure.include"
_EXCLUDE = "management.endpoints.web.exposure.exclude"
_DEFAULT_ACCESS = "management.endpoints.access.default"
_MAX_ACCESS = "management.endpoints.access.max-permitted"
_DEFAULT_ENABLED = "management.endpoints.enabled-by-default"
_PORT_SETTING = "management.server.port"
_SERVER_PORT = "server.port"
_WEB_APPLICATION_TYPE = "spring.main.web-application-type"
_ERROR_STACKTRACE_KEYS = ("server.error.include-stacktrace", "spring.web.error.include-stacktrace")
_SENSITIVE = frozenset({"configprops", "env", "heapdump", "httpexchanges", "httptrace", "logfile", "sessions"})
_VALUE_ENDPOINTS = frozenset({"configprops", "env"})
_ACCESS = {"none", "read-only", "unrestricted"}
_BOOLEAN_ACCESS = dict.fromkeys(("true", "on", "yes", "1"), "unrestricted") | dict.fromkeys(
    ("false", "off", "no", "0"), "none"
)
_LIST_KEYS = {_INCLUDE, _EXCLUDE}
_KEYS = _LIST_KEYS | {_DEFAULT_ACCESS, _MAX_ACCESS, _DEFAULT_ENABLED, _PORT_SETTING, _SERVER_PORT, _WEB_APPLICATION_TYPE}
_KEYS.update(_ERROR_STACKTRACE_KEYS)
_KEYS |= {f"management.endpoint.{endpoint}.{key}" for endpoint in _SENSITIVE for key in ("access", "enabled")}
_KEYS |= {f"management.endpoint.{endpoint}.show-values" for endpoint in _VALUE_ENDPOINTS}
_PREFIXES = {key.rsplit(".", count)[0] for key in _KEYS for count in range(1, key.count(".") + 1)}


class _YamlEntry(Protocol):
    @property
    def path(self) -> tuple[str, ...]: ...
    @property
    def value(self) -> str: ...
    @property
    def raw(self) -> str: ...
    @property
    def line(self) -> int: ...
    @property
    def opaque(self) -> bool: ...


@dataclass(frozen=True)
class _Setting:
    value: str | None
    line: int


def _decode_property(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        escape = match[1]
        if escape.startswith("u"):
            return chr(int(escape[1:], 16)) if len(escape) == 5 else "\x00"
        return {"t": "\t", "r": "\r", "n": "\n", "f": "\f"}.get(escape, escape)

    return _PROPERTY_ESCAPE.sub(replace, value)


def _properties_documents(lines: list[str]) -> Iterator[dict[str, _Setting]]:
    settings: dict[str, _Setting] = {}
    indexed: dict[str, dict[int, _Setting]] = {}
    continued: list[str] = []
    first_line = 0
    previous_comment = ""
    for lineno, raw in enumerate(lines, start=1):
        line = raw.lstrip(_PROPERTY_WS)
        if not continued and (not line or line.startswith(("#", "!"))):
            if line:
                next_line = lines[lineno].lstrip(_PROPERTY_WS) if lineno < len(lines) else ""
                if (raw.rstrip(_PROPERTY_WS) in {"#---", "!---"} and previous_comment != line[0]
                        and not next_line.startswith(line[0])):
                    yield _merge_indexed(settings, indexed)
                    settings, indexed = {}, {}
                previous_comment = line[0]
            continue
        if not continued:
            first_line = lineno
            previous_comment = ""
        if (len(line) - len(line.rstrip("\\"))) % 2:
            continued.append(line[:-1])
            continue
        if continued:
            continued.append(line)
            line = "".join(continued)
            continued.clear()
        match = _PROPERTY_KEY.match(line)
        if not match:
            continue
        key = _decode_property(match[0])
        remainder = line[match.end():].lstrip(_PROPERTY_WS)
        if remainder.startswith(("=", ":")):
            remainder = remainder[1:].lstrip(_PROPERTY_WS)
        setting = _Setting(_decode_property(remainder), first_line)
        if key in _KEYS:
            settings[key] = setting
            continue
        base, _, suffix = key.partition("[")
        if base not in _LIST_KEYS:
            continue
        index = _PROPERTY_INDEX.fullmatch("[" + suffix)
        if index:
            indexed.setdefault(base, {})[int(index[1])] = setting
        else:
            # Unsupported array notation may still override an ordinary list property.
            indexed.setdefault(base, {})[-1] = _Setting(None, first_line)
    yield _merge_indexed(settings, indexed)


def _merge_indexed(settings: dict[str, _Setting], indexed: dict[str, dict[int, _Setting]]) -> dict[str, _Setting]:
    for key, items in indexed.items():
        ordered = [items[index] for index in sorted(items)]
        tokens = [item.value for item in ordered]
        value = None
        if key not in settings and set(items) == set(range(len(items))) and all(_endpoint(token) for token in tokens):
            value = ",".join(token for token in tokens if token is not None)
        settings[key] = _Setting(value, ordered[0].line)
    return settings


def _endpoint(value: str | None) -> str | None:
    if value == "*":
        return value
    cleaned = (value or "").replace("-", "")
    if _ENDPOINT.fullmatch(cleaned) and any(char.isalnum() for char in cleaned):
        return cleaned.lower().replace(".", "")
    return None


def _endpoint_list(raw: str | None, *, flow: bool = False) -> set[str] | None:
    if raw is None:
        return None
    raw = raw.strip()
    if flow:
        if not raw.startswith("[") or not raw.endswith("]"):
            return None
        raw = raw[1:-1].strip().removesuffix(",")
    if not raw.strip():
        return set()
    endpoints = set()
    for item in raw.split(","):
        item = item.strip()
        if flow and len(item) >= 2 and item[0] == item[-1] and item[0] in "'\"":
            item = item[1:-1]
        endpoint = _endpoint(item)
        if endpoint is None:
            return None
        endpoints.add(endpoint)
    return endpoints


def _yaml_settings(entries: Iterable[_YamlEntry]) -> dict[str, _Setting]:
    settings: dict[str, _Setting] = {}
    sequences: dict[str, list[str | None]] = {}
    container_lines = {}
    uncertain = {}
    for entry in entries:
        if "[]" in entry.path:
            index = entry.path.index("[]")
            key = ".".join(entry.path[:index])
            if key in _LIST_KEYS:
                item = _endpoint(entry.value) if not entry.opaque and len(entry.path) == index + 1 else None
                sequences.setdefault(key, []).append(item)
            elif key in _KEYS or key in _PREFIXES:
                uncertain[key] = entry.line
            continue
        key = ".".join(entry.path)
        if key in _KEYS:
            value = entry.value if not entry.opaque else None
            if entry.opaque and key in _LIST_KEYS and entry.raw.startswith("["):
                endpoints = _endpoint_list(entry.raw, flow=True)
                value = None if endpoints is None else ",".join(sorted(endpoints))
            if key in settings:
                uncertain[key] = entry.line
            if entry.raw:
                settings[key] = _Setting(value, entry.line)
            else:
                settings[key] = _Setting(None if key not in _LIST_KEYS else "", entry.line)
                if key in _LIST_KEYS:
                    container_lines[key] = entry.line
        elif key in _PREFIXES:
            if entry.raw or key in container_lines:
                uncertain[key] = entry.line
            container_lines[key] = entry.line
    for key, items in sequences.items():
        value = ",".join(item for item in items if item is not None) if None not in items else None
        lineno = container_lines.get(key)
        if lineno is not None:
            settings[key] = _Setting(value, lineno)
        else:
            uncertain[key] = settings[key].line if key in settings else 0
    for key, lineno in uncertain.items():
        for target in _KEYS:
            if target == key or target.startswith(key + "."):
                settings[target] = _Setting(None, lineno)
    return settings


def _text(settings: dict[str, _Setting], key: str, default: str = "") -> str:
    setting = settings.get(key)
    if setting is None:
        return default
    return "\x00" if setting.value is None else setting.value.strip().lower()


def _configured_access(settings: dict[str, _Setting], access_key: str, enabled_key: str, default: str) -> str:
    if access_key in settings:
        access = _text(settings, access_key)
        return access if access in _ACCESS and enabled_key not in settings else "unknown"
    if enabled_key in settings:
        return _BOOLEAN_ACCESS.get(_text(settings, enabled_key), "unknown")
    return default


def _web_is_configured(settings: dict[str, _Setting], *, management: bool) -> bool:
    web_type = _text(settings, _WEB_APPLICATION_TYPE)
    if web_type not in {"", "servlet", "reactive"}:
        return False
    port_key = _PORT_SETTING if management and _PORT_SETTING in settings else _SERVER_PORT
    port = _text(settings, port_key)
    return port_key not in settings or bool(_PORT.fullmatch(port) and 0 <= int(port) <= 65535)


def _find_error_settings(path: str, settings: dict[str, _Setting]) -> list[Finding]:
    if not _web_is_configured(settings, management=False):
        return []
    return [
        Finding("CFG-SPRING-ERROR-STACKTRACE-EXPOSED", "high", path, settings[key].line,
                "This Spring Boot document configures the web error response to include a stack trace.",
                f"Set {key}=never and keep stack traces in protected server logs.")
        for key in _ERROR_STACKTRACE_KEYS
        if _text(settings, key) in {"always", "on-param", "on_param"}
    ]


def _find_actuator_settings(path: str, settings: dict[str, _Setting]) -> list[Finding]:
    include = settings.get(_INCLUDE)
    if include is None:
        return []
    included = _endpoint_list(include.value)
    excluded = _endpoint_list(settings[_EXCLUDE].value) if _EXCLUDE in settings else set()
    if not included or excluded is None or "*" in excluded or not _web_is_configured(settings, management=True):
        return []
    if _text(settings, _MAX_ACCESS, "unrestricted") not in {"read-only", "unrestricted"}:
        return []
    default_access = _configured_access(settings, _DEFAULT_ACCESS, _DEFAULT_ENABLED, "unrestricted")
    if default_access == "unknown":
        return []
    selected = (_SENSITIVE if "*" in included else _SENSITIVE & included) - excluded
    targets = []
    for endpoint in sorted(selected):
        prefix = f"management.endpoint.{endpoint}"
        if _configured_access(settings, prefix + ".access", prefix + ".enabled", default_access) in {
            "read-only", "unrestricted"
        }:
            targets.append(endpoint)
    if not targets:
        return []
    findings = [Finding(
        "CFG-SPRING-ACTUATOR-HTTP-EXPOSURE", "medium", path, include.line,
        f"This Spring Boot document selects potentially sensitive Actuator endpoints for HTTP exposure ({', '.join(targets)}).",
        "Limit HTTP exposure to the endpoints needed for operations and protect management routes with authentication and network controls.",
    )]
    for endpoint in targets:
        if endpoint not in _VALUE_ENDPOINTS:
            continue
        key = f"management.endpoint.{endpoint}.show-values"
        if _text(settings, key) == "always":
            findings.append(Finding(
                "CFG-SPRING-ACTUATOR-UNSANITIZED-VALUES", "high", path, settings[key].line,
                f"This Spring Boot document selects the {endpoint} Actuator endpoint for HTTP exposure and sets show-values to always.",
                "Set show-values to never or remove this endpoint from HTTP exposure. Review any exceptions and restrict access to authorized operators.",
            ))
    return findings


def scan_spring_config(
    path: str, text: str, yaml_documents: Callable[[str], Iterable[Iterable[_YamlEntry]]]
) -> list[Finding]:
    """Scan independent application documents without evaluating profiles or imports."""
    filename = PurePosixPath(path.replace("\\", "/")).name
    if not _FILE.fullmatch(filename) or len(text) > _MAX_CHARS:
        return []
    text = text.removeprefix("\ufeff")
    lines = re.split(r"\r\n|\n|\r", text)
    if len(lines) > _MAX_LINES:
        return []
    if filename.endswith(".properties"):
        documents = _properties_documents(lines)
    else:
        if any(len(line) - len(line.lstrip(" ")) > _MAX_YAML_INDENT or _UNSUPPORTED_YAML_KEY.match(line) for line in lines):
            return []
        documents = (_yaml_settings(entries) for entries in yaml_documents(text))
    findings = []
    for settings in documents:
        findings.extend(_find_actuator_settings(path, settings))
        findings.extend(_find_error_settings(path, settings))
    return findings
