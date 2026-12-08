"""Read package identities and locked versions without executing a package manager."""

import json
from pathlib import Path
import re
import tomllib

from .fileio import is_link, read_regular

LOCK_LIMIT = 16 * 1024 * 1024
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!-]{0,127}\Z", re.ASCII)
LOCKS = {"package-lock.json": "npm", "Cargo.lock": "crates.io", "uv.lock": "PyPI",
         "composer.lock": "Packagist"}


def load_lock(path):
    raw = read_regular(path, LOCK_LIMIT)
    text = raw.decode("utf-8-sig")
    return json.loads(text) if path.name.endswith(".json") or path.name == "composer.lock" else tomllib.loads(text)


def package_entries(filename, payload):
    if filename == "package-lock.json":
        if payload.get("lockfileVersion") not in (2, 3) or not isinstance(payload.get("packages"), dict):
            raise ValueError("npm inventory supports lockfile versions 2 and 3")
        for key, entry in payload["packages"].items():
            if entry.get("link") or not (key.startswith("node_modules/") or "/node_modules/" in key):
                continue
            inferred = key.rsplit("node_modules/", 1)[-1]
            yield entry.get("name", inferred), entry.get("version")
    elif filename == "composer.lock":
        for entry in payload["packages"] + payload.get("packages-dev", []):
            yield entry.get("name"), entry.get("version")
    else:
        for entry in payload["package"]:
            if filename == "Cargo.lock" and not str(entry.get("source", "")).startswith("registry+"):
                continue
            if filename == "uv.lock" and "registry" not in entry.get("source", {}):
                continue
            yield entry.get("name"), entry.get("version")


def collect(root: Path):
    if not root.is_dir() or is_link(root.lstat()):
        raise ValueError("inventory root must be a local directory, not a link")
    packages = set()
    files = []
    omitted_packages = 0
    unsupported_files = []
    for filename, ecosystem in LOCKS.items():
        path = root / filename
        if not path.exists() and not path.is_symlink():
            continue
        if is_link(path.lstat()) or not path.is_file():
            unsupported_files.append(filename)
            continue
        try:
            entries = tuple(package_entries(filename, load_lock(path)))
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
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
