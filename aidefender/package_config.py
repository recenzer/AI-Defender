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
_DISABLED = {"off", "n", "no", "f", "false", "0"}
_NPM_POLICIES = {
    "package-lock": ("false", "CFG-NPM-LOCKFILE-IGNORED", "medium",
                     "npm install is configured to ignore its lockfile.",
                     "Enable package-lock and use npm ci with a reviewed lockfile."),
    "dangerously-allow-all-scripts": ("true", "CFG-NPM-INSTALL-SCRIPTS-ALLOW-ALL", "high",
                                      "npm is configured to override its install-script approval policy.",
                                      "Remove the override and approve only reviewed dependency scripts."),
}
_YARN_POLICIES = {
    "enableHardenedMode": ("false", "CFG-YARN-HARDENED-MODE-DISABLED", "medium",
                           "Yarn's additional lockfile metadata validation is explicitly disabled.",
                           "Keep hardened mode enabled for untrusted pull requests."),
    "enableImmutableInstalls": ("false", "CFG-YARN-MUTABLE-INSTALLS", "medium",
                                "Yarn installs can change the lockfile even in CI.",
                                "Use immutable installs and review separate lockfile updates."),
    "enableScripts": ("true", "CFG-YARN-DEPENDENCY-SCRIPTS-ENABLED", "medium",
                      "Yarn is configured to run third-party dependency build scripts by default.",
                      "Disable default dependency scripts and allow reviewed exceptions in dependenciesMeta."),
    "enforceUnsafeHttp": ("true", "CFG-YARN-FORCE-HTTP", "high",
                          "Yarn is configured to rewrite HTTPS requests to plain HTTP.",
                          "Disable enforceUnsafeHttp and use HTTPS endpoints."),
}
_PIP_POLICIES = {
    "no-require-hashes": (_ENABLED, "CFG-PIP-HASH-CHECKING-DISABLED", "medium",
                          "pip is configured not to activate hash checking automatically from requirement hashes.",
                          "Remove no-require-hashes and use a fully hashed, pinned requirements file."),
    "no-build-isolation": (_ENABLED, "CFG-PIP-BUILD-ISOLATION-DISABLED", "medium",
                            "pip can build source distributions using the current environment.",
                            "Keep build isolation enabled or validate all build dependencies in a dedicated environment."),
}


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


def _registry(path, line, url, *, whatwg=False, allow_local_path=False):
    try:
        if allow_local_path and isinstance(url, str):
            candidate = urlsplit(url)
            if candidate.scheme == "file" and not candidate.netloc and candidate.path.startswith("/"):
                return []
            if candidate.scheme == "" and candidate.path.startswith(("./", "../", "/")) and not candidate.netloc:
                return []
        if remote_http(url, whatwg=whatwg):
            return [Finding("CFG-PACKAGE-HTTP-REGISTRY", "high", path, line,
                            "A non-loopback package registry is configured over unencrypted HTTP.",
                            "Use a trusted HTTPS registry and avoid sending credentials over HTTP.")]
    except ValueError:
        return [_gap(path, line)]
    return []


def _boolean_rule(path, line, value, policy):
    unsafe, rule, severity, message, remediation = policy
    if value == unsafe:
        return [Finding(rule, severity, path, line, message, remediation)]
    return [] if value in {"true", "false"} else [_gap(path, line)]


def _npm(path, text):
    # npm's project file uses the last occurrence of a scalar setting.
    values = {}
    for line, raw in enumerate(text.splitlines(), 1):
        content = raw.strip()
        if not content or content.startswith(("#", ";")):
            continue
        key, separator, value = content.partition("=")
        key = key.strip()
        if key != "strict-ssl" and key not in _NPM_POLICIES and not _REGISTRY.fullmatch(key):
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
        elif key in _NPM_POLICIES:
            results.extend(_boolean_rule(path, line, value.lower(), _NPM_POLICIES[key]))
        else:
            results.extend(_registry(path, line, value, whatwg=True))
    return results


def _yarn(path, docs):
    results = []
    settings = {}
    if len(docs) != 1:
        return [_gap(path)]
    for item in docs[0]:
        key = item.path[-1] if item.path else None
        is_registry = key in {"npmRegistryServer", "npmPublishRegistry", "npmAuditRegistry"} and (
            len(item.path) == 1 or (len(item.path) == 3 and item.path[0] == "npmScopes")
        )
        if not is_registry and not (len(item.path) == 1 and
                                    (key in _YARN_POLICIES or key in {"enableStrictSsl", "checksumBehavior"})):
            continue
        if item.opaque or item.path in settings:
            return [_gap(path, item.line)]
        settings[item.path] = item
    for keys, entry in settings.items():
        key = keys[-1]
        if key == "enableStrictSsl":
            if entry.value == "false":
                results.append(_disable_tls(path, entry.line))
            elif entry.value != "true":
                results.append(_gap(path, entry.line))
        elif key in _YARN_POLICIES:
            results.extend(_boolean_rule(path, entry.line, entry.value, _YARN_POLICIES[key]))
        elif key != "checksumBehavior":
            if entry.value not in {"null", "~"} or key == "npmRegistryServer":
                results.extend(_registry(path, entry.line, entry.value, whatwg=True))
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


def _check_hosts(path, hosts):
    results = []
    for host in hosts:
        try:
            if _remote_host(host):
                results.append(_untrusted_host(path, 1))
        except ValueError:
            results.append(_gap(path))
    return results


def _uv(path, text, project):
    data = tomllib.loads(text)
    if project:
        data = data.get("tool", {})
        if not isinstance(data, dict):
            raise ValueError("Invalid tool table")
        data = data.get("uv", {})
    if not isinstance(data, dict):
        raise ValueError("Invalid uv table")
    results = []
    hosts = data.get("allow-insecure-host", [])
    if not isinstance(hosts, list):
        results.append(_gap(path))
    else:
        # TOML permits dotted and quoted keys. File-level scope avoids guessing a position.
        results.extend(_check_hosts(path, hosts))
    strategy = data.get("index-strategy", "first-index")
    if strategy in ("unsafe-best-match", "unsafe-first-match"):
        results.append(Finding("CFG-UV-UNSAFE-INDEX-STRATEGY", "medium", path, 1,
                               "uv is configured to consider multiple indexes for the same package.",
                               "Use first-index and assign explicit indexes for private packages."))
    elif strategy != "first-index":
        results.append(_gap(path))
    for key in ("default-index", "index-url"):
        if key in data:
            results.extend(_registry(path, 1, data[key], allow_local_path=True))
    indexes = data.get("index", [])
    if not isinstance(indexes, list) or not all(isinstance(index, dict) and "url" in index for index in indexes):
        results.append(_gap(path))
    else:
        for index in indexes:
            results.extend(_registry(path, 1, index["url"], allow_local_path=True))
    return list(dict.fromkeys(results))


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
        results.extend(_check_hosts(path, values.get("trusted-host", "").split()))
        if section != "index":
            for key, (unsafe, rule, severity, message, remediation) in _PIP_POLICIES.items():
                if key not in values:
                    continue
                value = values[key].lower()
                if value in unsafe:
                    results.append(Finding(rule, severity, path, 1, message, remediation))
                elif value not in _ENABLED | _DISABLED:
                    results.append(_gap(path))
        if values.get("no-index", "").lower() in _ENABLED:
            continue
        extra = values.get("extra-index-url", "").split()
        if "index-url" in values:
            results.extend(_registry(path, 1, values["index-url"], allow_local_path=True))
        for url in extra:
            results.extend(_registry(path, 1, url, allow_local_path=True))
        if section == "index":
            continue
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
