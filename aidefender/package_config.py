"""Static checks for package clients. Values are never echoed, interpolated or fetched."""

import configparser
from pathlib import PurePosixPath
import re
import tomllib
from urllib.parse import urlsplit

from .endpoints import loopback, remote_http
from .model import Finding


PACKAGE_FILES = {".npmrc", ".yarnrc.yml", "pip.ini", "pip.conf", "uv.toml", "pyproject.toml"}
_REGISTRY = re.compile(r"(?:@[a-zA-Z0-9._-]+:)?registry")
_ENABLED = {"on", "y", "yes", "t", "true", "1"}


def _gap(path, line=1):
    return Finding("SCAN.INPUT.INCOMPLETE", "medium", path, line,
                   "A package client setting could not be inspected as a literal.",
                   "Validate the configuration and review values supplied by the environment.")


def _disable_tls(path, line):
    return Finding("CFG-PACKAGE-TLS-VERIFY-OFF", "high", path, line,
                   "The package client is configured to ignore TLS certificate errors.",
                   "Restore strict TLS verification and configure the required trusted CA.")


def _untrusted_host(path, line):
    return Finding("CFG-PACKAGE-UNVERIFIED-HOST", "high", path, line,
                   "A non-loopback package host is explicitly exempted from normal TLS verification.",
                   "Remove the host exception and configure a trusted certificate or CA.")


def _registry(path, line, url):
    try:
        if remote_http(url, whatwg=True):
            return [Finding("CFG-PACKAGE-HTTP-REGISTRY", "high", path, line,
                            "A non-loopback npm registry is configured over unencrypted HTTP.",
                            "Use a trusted HTTPS registry and avoid sending credentials over HTTP.")]
    except ValueError:
        return [_gap(path, line)]
    return []


def _npm(path, text):
    # npm's project file uses the last occurrence of a scalar setting.
    values = {}
    for line, raw in enumerate(text.splitlines(), 1):
        content = raw.strip()
        if not content or content.startswith(("#", ";")):
            continue
        key, separator, value = content.partition("=")
        key = key.strip()
        if key != "strict-ssl" and not _REGISTRY.fullmatch(key):
            continue
        value = re.split(r"(?<=\s)[;#]", value.strip(), maxsplit=1)[0].strip()
        if len(value) > 1 and value[0] in "'\"" and value[-1] == value[0]:
            value = value[1:-1]
        values[key] = (line, value if separator else "true")
    results = []
    for key, (line, value) in values.items():
        if key == "strict-ssl":
            if value.lower() == "false":
                results.append(_disable_tls(path, line))
            elif value.lower() != "true":
                results.append(_gap(path, line))
        else:
            results.extend(_registry(path, line, value))
    return results


def _yarn(path, docs):
    results = []
    settings = {}
    if len(docs) != 1:
        return [_gap(path)]
    for item in docs[0]:
        if item.path not in {("enableStrictSsl",), ("checksumBehavior",)}:
            continue
        if item.opaque or item.path in settings:
            return [_gap(path, item.line)]
        settings[item.path] = item
    for (key,), entry in settings.items():
        if key == "enableStrictSsl":
            if entry.value == "false":
                results.append(_disable_tls(path, entry.line))
            elif entry.value != "true":
                results.append(_gap(path, entry.line))
        elif entry.value == "ignore":
            results.append(Finding("CFG-YARN-CHECKSUM-IGNORE", "high", path, entry.line,
                                   "Yarn is configured to ignore a cache checksum mismatch.",
                                   "Use checksumBehavior: throw and investigate differences before replacing a cache entry."))
        elif entry.value not in {"throw", "reset", "update"}:
            results.append(_gap(path, entry.line))
    return results


def _remote_host(raw):
    if not isinstance(raw, str) or not raw or any(c in raw for c in "$%{}\\") or any(c.isspace() for c in raw):
        raise ValueError("Unresolved host")
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    if not parsed.hostname or parsed.port == 0 or parsed.username is not None:
        raise ValueError("Invalid host")
    return not loopback(parsed.hostname)


def _uv(path, text, project):
    data = tomllib.loads(text)
    if project:
        data = data.get("tool", {})
        if not isinstance(data, dict):
            raise ValueError("Invalid tool table")
        data = data.get("uv", {})
    if not isinstance(data, dict):
        raise ValueError("Invalid uv table")
    hosts = data.get("allow-insecure-host", [])
    if not isinstance(hosts, list):
        return [_gap(path)]
    if any(_remote_host(host) for host in hosts):
        # TOML permits dotted and quoted keys. File-level scope avoids guessing a position.
        return [_untrusted_host(path, 1)]
    return []


def _pip(path, text):
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#", ";"))
    parser.read_string(text)
    results = []

    def settings(section):
        if not parser.has_section(section):
            return {}
        return {key.replace("_", "-"): value for key, value in parser[section].items()}

    common = settings("global")
    for section in ("install", "download", "wheel", "index"):
        values = {**common, **settings(section)}
        if any(_remote_host(host) for host in values.get("trusted-host", "").split()):
            results.append(_untrusted_host(path, 1))
        if section == "index" or values.get("no-index", "").lower() in _ENABLED:
            continue
        extra = values.get("extra-index-url", "").split()
        if not extra:
            continue
        primary = values.get("index-url", "https://pypi.org/simple").rstrip("/")
        try:
            if any(not urlsplit(url).hostname or urlsplit(url).scheme not in {"https", "http"} for url in extra):
                results.append(_gap(path))
            elif any(url.rstrip("/") != primary for url in extra):
                results.append(Finding("CFG-PIP-MULTIPLE-INDEXES", "medium", path, 1,
                                       "pip may select a dependency from an additional package index.",
                                       "Use a single trusted index or proxy and lock the expected package hashes."))
        except ValueError:
            results.append(_gap(path))
    return list(dict.fromkeys(results))


def scan_package_config(path, text, parse_yaml):
    name = PurePosixPath(path.replace("\\", "/").lower()).name
    try:
        if name == ".npmrc":
            return _npm(path, text)
        if name == ".yarnrc.yml":
            return _yarn(path, parse_yaml(text, keep_opaque=True))
        if name in {"pip.conf", "pip.ini"}:
            return _pip(path, text)
        if name in {"uv.toml", "pyproject.toml"}:
            return _uv(path, text, name == "pyproject.toml")
    except (ValueError, configparser.Error, RecursionError):
        return [_gap(path)]
    return []
