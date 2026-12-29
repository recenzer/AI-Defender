"""Compare a full installed npm tree with lock-authenticated local tarballs."""

import base64
import gzip
from hashlib import sha256, sha512
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import tarfile
from time import monotonic
import zlib

from .fileio import is_link, read_regular
from .inventory import LOCK_LIMIT, VERSION

_PACKAGE_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_FILE_PART = re.compile(r"[A-Za-z0-9._@+-][A-Za-z0-9 ._@+-]{0,119}\Z", re.ASCII)
_DEVICES = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])\Z", re.ASCII | re.IGNORECASE)
_SRI = re.compile(r"sha512-([A-Za-z0-9+/]{86}==)\Z", re.ASCII)
LOCK_DIGEST = re.compile(r"[a-f0-9]{64}\Z", re.ASCII)
_MAX_PACKAGES = 10_000
_MAX_ENTRIES = 200_000
_MAX_ARCHIVE_PATHS = 50_000
_MAX_ISSUES = 1000
_MAX_ARCHIVE = 16 * 1024 * 1024
_MAX_EXPANDED = 64 * 1024 * 1024
_MAX_FILE = 16 * 1024 * 1024
_MAX_TOTAL_BYTES = 512 * 1024 * 1024


class _Incomplete(Exception):
    pass


class _Limit(_Incomplete):
    pass


class _Mismatch(Exception):
    pass


class _Audit:
    def __init__(self):
        self.deadline = monotonic() + 60
        self.entries = 0
        self.verified = 0
        self.bytes = 0
        self.issues = []

    def check_time(self):
        if monotonic() >= self.deadline:
            raise _Limit("time_limit")

    def entry(self):
        self.check_time()
        self.entries += 1
        if self.entries > _MAX_ENTRIES:
            raise _Limit("entry_limit")

    def read(self, size):
        self.bytes += size
        if self.bytes > _MAX_TOTAL_BYTES:
            raise _Limit("byte_limit")

    def issue(self, code, *, gap=False, path=None):
        if len(self.issues) >= _MAX_ISSUES - 1:
            raise _Limit("issue_limit")
        self.issues.append({"code": code, "status": "incomplete" if gap else "mismatch",
                            **({"path": path} if path is not None else {})})


def _entry(path):
    info = path.lstat()
    if is_link(info) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise _Incomplete("unsupported_filesystem_entry")
    return info


def _root(path):
    if not stat.S_ISDIR(_entry(path).st_mode):
        raise _Incomplete("expected_directory")
    return path


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _Incomplete("duplicate_json_field")
        result[key] = value
    return result


def _read_json(raw):
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs)


def _portable(part):
    return (_FILE_PART.fullmatch(part) and part not in {".", ".."} and not part.endswith((".", " ")) and
            not _DEVICES.fullmatch(part.split(".", 1)[0].rstrip(" ")))


def _package_part(part):
    return _PACKAGE_PART.fullmatch(part) and _portable(part)


def _package_name(name):
    if not isinstance(name, str) or len(name) > 256:
        return False
    parts = name.split("/")
    if len(parts) == 1:
        return bool(_package_part(parts[0]))
    return len(parts) == 2 and parts[0].startswith("@") and bool(_package_part(parts[0][1:]) and _package_part(parts[1]))


def _slot_name(slot):
    if len(slot) > 500:
        return None
    parts = slot.split("/")
    offset = 0
    name = None
    while offset < len(parts):
        if parts[offset] != "node_modules" or offset + 1 >= len(parts):
            return None
        end = offset + (3 if parts[offset + 1].startswith("@") else 2)
        candidate = "/".join(parts[offset + 1:end])
        if not _package_name(candidate):
            return None
        name, offset = candidate, end
    return name


def _lock(root, audit, lock_digest):
    try:
        (root / "npm-shrinkwrap.json").lstat()
    except FileNotFoundError:
        pass
    else:
        raise _Incomplete("unsupported_shrinkwrap")
    raw = read_regular(root / "package-lock.json", LOCK_LIMIT)
    if lock_digest and sha256(raw).hexdigest() != lock_digest:
        raise _Mismatch("lock_digest_mismatch")
    payload = _read_json(raw)
    if (not isinstance(payload, dict) or type(payload.get("lockfileVersion")) is not int or
            payload["lockfileVersion"] not in (2, 3) or not isinstance(payload.get("packages"), dict) or
            not isinstance(payload["packages"].get(""), dict)):
        raise _Incomplete("unsupported_lockfile")
    if len(payload["packages"]) > _MAX_PACKAGES + 1:
        raise _Limit("package_limit")
    locked = {}
    known = set()
    for slot, entry in payload["packages"].items():
        if not slot:
            continue
        name = _slot_name(slot)
        if not name or not isinstance(entry, dict):
            audit.issue("unsupported_lock_entry", gap=True)
            continue
        if slot.lower() in known:
            raise _Incomplete("ambiguous_package_paths")
        known.add(slot.lower())
        locked[slot] = entry
    return locked


def _installed(root, audit):
    packages = {}
    modules = [root / "node_modules"]
    seen = set()
    while modules:
        folder = modules.pop()
        try:
            _root(folder)
        except FileNotFoundError:
            continue
        with os.scandir(folder) as entries:
            slots = []
            for entry in entries:
                audit.entry()
                path = Path(entry.path)
                if entry.name in {".bin", ".package-lock.json"}:
                    continue
                if entry.name.startswith("@") and _package_part(entry.name[1:]):
                    _root(path)
                    with os.scandir(path) as scoped:
                        for item in scoped:
                            audit.entry()
                            slots.append(Path(item.path))
                else:
                    slots.append(path)
        for path in slots:
            relative = path.relative_to(root).as_posix()
            if not _slot_name(relative) or not stat.S_ISDIR(_entry(path).st_mode):
                audit.issue("unexpected_module_entry")
                continue
            if relative.lower() in seen:
                raise _Incomplete("ambiguous_package_paths")
            if len(packages) >= _MAX_PACKAGES:
                raise _Limit("package_limit")
            seen.add(relative.lower())
            packages[relative] = path
            modules.append(path / "node_modules")
    return packages


def _archive(cache, integrity, audit):
    match = _SRI.fullmatch(integrity) if isinstance(integrity, str) else None
    if not match:
        raise _Incomplete("unsupported_integrity")
    expected = base64.b64decode(match[1], validate=True)
    if len(expected) != 64 or base64.b64encode(expected).decode("ascii") != match[1]:
        raise _Incomplete("unsupported_integrity")
    token = expected.hex()
    folder = cache
    for part in ("_cacache", "content-v2", "sha512", token[:2], token[2:4]):
        folder = _root(folder / part)
    blob = folder / token[4:]
    raw = read_regular(blob, _MAX_ARCHIVE)
    audit.read(len(raw))
    if sha512(raw).digest() != expected:
        raise _Incomplete("archive_integrity_mismatch")
    limit = min(_MAX_EXPANDED, _MAX_TOTAL_BYTES - audit.bytes)
    with gzip.GzipFile(fileobj=BytesIO(raw)) as stream:
        unpacked = stream.read(limit + 1)
    if len(unpacked) > limit:
        raise _Incomplete("archive_expansion_limit")
    audit.read(len(unpacked))
    return unpacked


def _expected_files(unpacked, audit):
    expected = {}
    manifest = None
    seen = set()
    namespace = {}
    with tarfile.open(fileobj=BytesIO(unpacked), mode="r:") as archive:
        for member in archive:
            audit.entry()
            if member.name == "package" and member.isdir():
                continue
            parts = member.name.split("/")
            if (not 2 <= len(parts) <= 24 or parts[0] != "package" or parts[1].lower() == "node_modules" or
                    len(member.name) > 500 or any(not _portable(part) or part.lower() == ".gitignore" for part in parts)):
                raise _Incomplete("unsupported_archive_path")
            relative = "/".join(parts[1:])
            if relative.lower() in seen:
                raise _Incomplete("ambiguous_archive_paths")
            seen.add(relative.lower())
            regular = member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and member.sparse is None
            if (not regular and not member.isdir()) or member.size > _MAX_FILE or member.size < 0:
                raise _Incomplete("unsupported_archive_member")
            for end in range(2, len(parts) + 1):
                key = "/".join(parts[1:end])
                directory = end < len(parts) or member.isdir()
                if namespace.setdefault(key.lower(), (key, directory)) != (key, directory):
                    raise _Incomplete("ambiguous_archive_paths")
                if len(namespace) > _MAX_ARCHIVE_PATHS:
                    raise _Incomplete("archive_path_limit")
            if regular:
                with archive.extractfile(member) as stream:
                    content = stream.read(_MAX_FILE + 1)
                if len(content) != member.size:
                    raise _Incomplete("invalid_archive")
                expected[relative] = sha256(content).digest()
                if relative == "package.json":
                    manifest = _read_json(content)
    return expected, manifest


def _compare(folder, slot, expected, audit):
    missing = set(expected)
    dirs = [(folder, "")]
    seen = set()
    while dirs:
        directory, prefix = dirs.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                audit.entry()
                path = Path(entry.path)
                if not prefix and entry.name == "node_modules":
                    continue
                relative = prefix + entry.name
                if not _portable(entry.name) or len(relative) > 500 or relative.lower() in seen:
                    raise _Incomplete("unsupported_installed_path")
                seen.add(relative.lower())
                if stat.S_ISDIR(_entry(path).st_mode):
                    if relative in expected:
                        missing.discard(relative)
                        audit.issue("package_file_replaced_by_directory", path=f"{slot}/{relative}")
                    else:
                        dirs.append((path, relative + "/"))
                elif relative not in expected:
                    audit.issue("extra_package_file", path=f"{slot}/{relative}")
                else:
                    missing.discard(relative)
                    raw = read_regular(path, _MAX_FILE)
                    audit.read(len(raw))
                    if sha256(raw).digest() != expected[relative]:
                        audit.issue("modified_package_file", path=f"{slot}/{relative}")
    for relative in sorted(missing):
        audit.issue("missing_package_file", path=f"{slot}/{relative}")


def audit_npm_installed(root: Path, cache: Path, *, lock_digest: str | None = None):
    audit = _Audit()
    try:
        if lock_digest is not None and (not isinstance(lock_digest, str) or not LOCK_DIGEST.fullmatch(lock_digest)):
            raise _Incomplete("invalid_expected_lock_digest")
        if not cache.is_absolute():
            raise _Incomplete("expected_absolute_cache_path")
        _root(cache)
        locked = _lock(_root(root), audit, lock_digest)
        installed = _installed(root, audit)
        for slot in sorted(installed.keys() - locked.keys()):
            audit.issue("unexpected_package", path=slot)
        for slot, entry in sorted(locked.items()):
            audit.check_time()
            if entry.get("link") or entry.get("inBundle"):
                audit.issue("unsupported_link_or_bundle", path=slot, gap=True)
                continue
            if slot not in installed:
                audit.issue("missing_package", path=slot)
                continue
            name, version = entry.get("name", _slot_name(slot)), entry.get("version")
            if not _package_name(name) or not isinstance(version, str) or not VERSION.fullmatch(version):
                audit.issue("unsupported_lock_identity", path=slot, gap=True)
                continue
            try:
                count = len(audit.issues)
                expected, manifest = _expected_files(_archive(cache, entry.get("integrity"), audit), audit)
                if not isinstance(manifest, dict) or manifest.get("name") != name or manifest.get("version") != version:
                    raise _Incomplete("archive_identity_mismatch")
                _compare(installed[slot], slot, expected, audit)
                if len(audit.issues) == count:
                    audit.verified += 1
            except _Limit:
                raise
            except _Incomplete as error:
                audit.issue(str(error), path=slot, gap=True)
            except FileNotFoundError:
                audit.issue("archive_or_file_unavailable", path=slot, gap=True)
            except (OSError, EOFError, ValueError, RecursionError, tarfile.TarError, zlib.error):
                audit.issue("package_unreadable", path=slot, gap=True)
    except _Incomplete as error:
        audit.issues.append({"code": str(error), "status": "incomplete"})
    except _Mismatch as error:
        audit.issues.append({"code": str(error), "status": "mismatch"})
    except (OSError, ValueError, RecursionError):
        audit.issues.append({"code": "installed_tree_or_inputs_unavailable", "status": "incomplete"})
    status = "incomplete" if any(item["status"] == "incomplete" for item in audit.issues) else (
        "blocked" if audit.issues else "passed")
    return {"version": 1, "status": status, "verified_packages": audit.verified, "issues": audit.issues}
