"""Read dependency identities from selected root lockfiles without a package manager.

The advisory inventory covers named registry dependencies. Local project source
and workspace contents need separate artifact checks.
A single npm-shrinkwrap.json describes a legacy npm installation. If both npm
lockfiles are present, installer versions can choose different inputs.
"""

import json
from pathlib import Path
import re
import stat
import tomllib
from urllib.parse import unquote, urlsplit

from .fileio import is_link, read_regular

LOCK_LIMIT = 16 * 1024 * 1024
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!-]{0,127}\Z", re.ASCII)
_NPM_LOCKS = ("npm-shrinkwrap.json", "package-lock.json")
LOCKS = {**dict.fromkeys(_NPM_LOCKS, "npm"), "Cargo.lock": "crates.io", "uv.lock": "PyPI",
         "composer.lock": "Packagist"}
_CRATES_SOURCES = {
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
}
_PYPI_SOURCES = {"https://pypi.org/simple", "https://pypi.org/simple/"}


def _lock_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in lockfile")
        result[key] = value
    return result


def load_lock(path, expected=None):
    return decode_lock(path.name, read_regular(path, LOCK_LIMIT, expected).decode("utf-8-sig"))


def decode_lock(filename, text):
    if filename.endswith(".json") or filename == "composer.lock":
        return json.loads(text, object_pairs_hook=_lock_object)
    return tomllib.loads(text)


def _npm_registry_entry(entry, name, version):
    if "resolved" not in entry:
        # npm can omit registry resolutions while retaining package identities.
        return True
    resolved = entry["resolved"]
    if not all(isinstance(item, str) for item in (resolved, name, version)):
        return False
    url = urlsplit(resolved)
    archive = f"/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
    return (url.scheme == "https" and url.netloc == "registry.npmjs.org"
            and not url.query and not url.fragment and unquote(url.path) == archive)


def _composer_local_dist(entry):
    dist = entry.get("dist")
    if dist is None:
        return False
    if not isinstance(dist, dict) or dist.get("type") == "path":
        return True
    url = dist.get("url")
    return url is not None and (not isinstance(url, str) or urlsplit(url).scheme not in {"https", "http"})


def package_entries(filename, payload):
    if filename in _NPM_LOCKS:
        if payload.get("lockfileVersion") not in (2, 3) or not isinstance(payload.get("packages"), dict):
            raise ValueError("npm inventory supports lockfile versions 2 and 3")
        for key, entry in payload["packages"].items():
            if not (key.startswith("node_modules/") or "/node_modules/" in key):
                continue
            if entry.get("link") or entry.get("inBundle"):
                yield None, None
                continue
            inferred = key.rsplit("/node_modules/", 1)[-1].removeprefix("node_modules/")
            name, version = entry.get("name", inferred), entry.get("version")
            yield (name, version) if _npm_registry_entry(entry, name, version) else (None, None)
    elif filename == "composer.lock":
        for entry in payload["packages"] + payload.get("packages-dev", []):
            yield (None, None) if _composer_local_dist(entry) else (entry.get("name"), entry.get("version"))
    else:
        for entry in payload["package"]:
            source = entry.get("source")
            if filename == "Cargo.lock":
                if "source" not in entry:
                    continue
                supported = isinstance(source, str) and source in _CRATES_SOURCES
            else:
                if source in ({"editable": "."}, {"virtual": "."}):
                    continue
                registry = source.get("registry") if isinstance(source, dict) and len(source) == 1 else None
                supported = isinstance(registry, str) and registry in _PYPI_SOURCES
            yield (entry.get("name"), entry.get("version")) if supported else (None, None)


def collect(root: Path):
    if not root.is_dir() or is_link(root.lstat()):
        raise ValueError("inventory root must be a local directory, not a link")
    packages = set()
    files = []
    omitted_packages = 0
    unsupported_files = []
    present = {}
    for filename in LOCKS:
        try:
            present[filename] = (root / filename).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            present[filename] = None
    conflicting_npm_locks = all(filename in present for filename in _NPM_LOCKS)
    for filename, info in present.items():
        ecosystem = LOCKS[filename]
        if (conflicting_npm_locks and ecosystem == "npm"
                or info is None or is_link(info) or not stat.S_ISREG(info.st_mode)):
            unsupported_files.append(filename)
            continue
        try:
            entries = tuple(package_entries(filename, load_lock(root / filename, info)))
        except (OSError, AttributeError, KeyError, TypeError, ValueError, RecursionError):
            unsupported_files.append(filename)
            continue
        files.append(filename)
        for name, version in entries:
            if not isinstance(name, str) or not name or len(name) > 256 or not isinstance(version, str) or not VERSION.fullmatch(version):
                omitted_packages += 1
                continue
            packages.add((ecosystem, name, version))
    return {
        "lockfiles": files,
        "packages": [dict(ecosystem=e, name=n, version=v) for e, n, v in sorted(packages)],
        "unsupported_files": unsupported_files,
        "omitted_packages": omitted_packages,
    }
