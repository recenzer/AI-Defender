"""Review literal ASP.NET Core hosting settings in deployment manifests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .model import Finding

if TYPE_CHECKING:
    from .config import _Entry


_FORWARDED_HEADERS = {"ASPNETCORE_FORWARDEDHEADERS_ENABLED", "DOTNET_FORWARDEDHEADERS_ENABLED"}
_LEGACY_PROXY_SWITCH = "MICROSOFT_ASPNETCORE_HTTPOVERRIDES_IGNORE_UNKNOWN_PROXIES_WITHOUT_FOR"
_HOST_ENVIRONMENTS = {"ASPNETCORE_ENVIRONMENT", "DOTNET_ENVIRONMENT"}
_CAPTURE_STARTUP_ERRORS = "ASPNETCORE_CAPTURESTARTUPERRORS"
_DETAILED_ERRORS = "ASPNETCORE_DETAILEDERRORS"
_JWT_REQUIRE_HTTPS_METADATA = "authentication:schemes:bearer:requirehttpsmetadata"
_JWT_METADATA_ADDRESS = "authentication:schemes:bearer:metadataaddress"
_JWT_AUTHORITY = "authentication:schemes:bearer:authority"
_JWT_ADDRESS_KEYS = {_JWT_METADATA_ADDRESS, _JWT_AUTHORITY}
_JWT_KEYS = _JWT_ADDRESS_KEYS | {_JWT_REQUIRE_HTTPS_METADATA}
_YAML_NULL = {"null", "Null", "NULL", "~"}
_SETTING_NAMES = _FORWARDED_HEADERS | _HOST_ENVIRONMENTS | {
    _LEGACY_PROXY_SWITCH, _CAPTURE_STARTUP_ERRORS, _DETAILED_ERRORS,
}
_KUBE_ENV = {
    (container, "[]", "env", "[]")
    for container in ("containers", "initContainers", "ephemeralContainers")
}


@dataclass(frozen=True)
class _Setting:
    value: str | None
    line: int


def _jwt_key(name: str) -> str:
    return name.replace("__", ":").lower()


def _is_supported_setting(name: str) -> bool:
    return name in _SETTING_NAMES or _jwt_key(name) in _JWT_KEYS


def _declared_environment(settings: dict[str, _Setting]) -> str | None:
    environments = {
        setting.value.lower() if setting.value is not None else None
        for name, setting in settings.items()
        if name in _HOST_ENVIRONMENTS
    }
    return environments.pop() if len(environments) == 1 else None


def _review_forwarding(path: str, name: str, setting: _Setting) -> Finding | None:
    value = setting.value.lower() if setting.value is not None else None
    if name in _FORWARDED_HEADERS and value == "true":
        return Finding(
            rule="CFG-ASPNET-UNRESTRICTED-FORWARDED-HEADERS",
            severity="high",
            path=path,
            line=setting.line,
            message=(
                "An enabled environment setting requests ASP.NET Core forwarded-header processing "
                "without its default trusted-proxy restrictions."
            ),
            remediation="Remove this setting and explicitly configure the forwarded headers and trusted proxy addresses.",
        )
    if name == _LEGACY_PROXY_SWITCH and value in {"true", "1"}:
        return Finding(
            rule="CFG-ASPNET-LEGACY-UNKNOWN-PROXIES",
            severity="medium",
            path=path,
            line=setting.line,
            message=(
                "On ASP.NET Core runtimes that support this compatibility switch, it relaxes "
                "proxy validation when X-Forwarded-For processing is disabled."
            ),
            remediation="Remove the compatibility switch and configure the trusted proxy addresses.",
        )
    return None


def _review_startup_errors(path: str, settings: dict[str, _Setting]) -> Finding | None:
    if _declared_environment(settings) != "production":
        return None

    capture = settings.get(_CAPTURE_STARTUP_ERRORS)
    detailed = settings.get(_DETAILED_ERRORS)
    if capture is None or detailed is None:
        return None
    if any(setting.value is None or setting.value.lower() not in {"true", "1"} for setting in (capture, detailed)):
        return None
    return Finding(
        rule="CFG-ASPNET-PRODUCTION-STARTUP-DETAILS",
        severity="medium",
        path=path,
        line=detailed.line,
        message=(
            "The declared Production environment requests startup error capture and detailed startup error pages. "
            "A captured startup error can expose exception details to clients."
        ),
        remediation="Disable detailed startup errors and record exception details in restricted application logs.",
    )


def _is_literal_http_address(value: str | None) -> bool:
    if not value or any(char.isspace() or not char.isprintable() or char in '$\\{}<>"' for char in value):
        return False
    try:
        address = urlsplit(value)
        return address.scheme == "http" and bool(address.hostname) and address.port != 0 and address.netloc.count("@") <= 1
    except ValueError:
        return False


def _review_jwt_metadata(path: str, settings: dict[str, _Setting]) -> Finding | None:
    if _declared_environment(settings) == "development":
        return None

    jwt: dict[str, _Setting] = {}
    for name, setting in settings.items():
        key = _jwt_key(name)
        if key in _JWT_KEYS:
            if key in jwt:
                # The environment provider maps multiple spellings to the same configuration key.
                return None
            jwt[key] = setting

    require_https = jwt.get(_JWT_REQUIRE_HTTPS_METADATA)
    if require_https is None or require_https.value is None or require_https.value.strip().lower() != "false":
        return None
    endpoint = jwt.get(_JWT_METADATA_ADDRESS)
    if endpoint is None or endpoint.value == "":
        endpoint = jwt.get(_JWT_AUTHORITY)
    if endpoint is None or not _is_literal_http_address(endpoint.value):
        return None
    return Finding(
        rule="CFG-ASPNET-HTTP-JWT-METADATA",
        severity="medium",
        path=path,
        line=require_https.line,
        message="The declared settings for the Bearer JWT scheme permit OpenID Connect discovery over plaintext HTTP.",
        remediation="Use HTTPS for the metadata endpoint and keep RequireHttpsMetadata enabled.",
    )


def _review_settings(path: str, settings: dict[str, _Setting]) -> list[Finding]:
    findings = [
        finding
        for name, setting in settings.items()
        if (finding := _review_forwarding(path, name, setting)) is not None
    ]
    startup = _review_startup_errors(path, settings)
    if startup is not None:
        findings.append(startup)
    jwt_metadata = _review_jwt_metadata(path, settings)
    if jwt_metadata is not None:
        findings.append(jwt_metadata)
    return findings


def scan_aspnet_compose(path: str, entries: list[_Entry]) -> list[Finding]:
    settings: dict[str, dict[str, _Setting]] = {}
    for entry in entries:
        option = entry.path
        if len(option) != 4 or option[0] != "services" or option[1] == "[]" or option[2] != "environment":
            continue
        if option[-1] == "[]":
            name, separator, literal = entry.value.partition("=")
            value = literal if separator else None
        else:
            name = option[-1]
            value = entry.value if entry.raw and entry.raw not in _YAML_NULL else None
        if _is_supported_setting(name):
            settings.setdefault(option[1], {})[name] = _Setting(None if entry.opaque else value, entry.line)

    return [finding for service in settings.values() for finding in _review_settings(path, service)]


def scan_aspnet_kubernetes(path: str, entries: list[_Entry], prefix: tuple[str, ...]) -> list[Finding]:
    fields_by_item: dict[tuple[int, ...], dict[str, _Entry]] = {}
    for entry in entries:
        option = entry.path[len(prefix):]
        if entry.path[:len(prefix)] != prefix or option[:-1] not in _KUBE_ENV:
            continue
        if option[-1] in {"name", "value", "valueFrom"} and len(entry.list_items) == 2:
            fields_by_item.setdefault(entry.list_items, {})[option[-1]] = entry

    settings: dict[int, dict[str, _Setting]] = {}
    for (container, _), fields in fields_by_item.items():
        name = fields.get("name")
        if name is None or name.opaque or not _is_supported_setting(name.value):
            continue
        value = fields.get("value")
        from_reference = fields.get("valueFrom")
        if from_reference is not None and from_reference.raw not in _YAML_NULL:
            value = None
        setting = _Setting(None, name.line)
        # Plain environment names and URLs can be strings. Boolean-like flags need quotes.
        if value is not None and not value.opaque and (
            value.raw.startswith(("'", '"'))
            or name.value in _HOST_ENVIRONMENTS and value.value.lower() in {"production", "staging", "development"}
            or _jwt_key(name.value) in _JWT_ADDRESS_KEYS and value.value.lower().startswith(("http://", "https://"))
        ):
            setting = _Setting(value.value, value.line)
        settings.setdefault(container, {})[name.value] = setting

    return [finding for container in settings.values() for finding in _review_settings(path, container)]
