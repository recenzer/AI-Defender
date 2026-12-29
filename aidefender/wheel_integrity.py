"""Verify a pinned Python wheel and its RECORD without extracting or importing it."""

import base64
import csv
from email.parser import BytesHeaderParser
import hashlib
from io import BytesIO, StringIO
from pathlib import Path
import re
import stat
import struct
import unicodedata
import zipfile
import zlib

from .fileio import read_regular
from .secrets import redact_credentials

_MAX_ARCHIVE = 64 * 1024 * 1024
_MAX_EXPANDED = 256 * 1024 * 1024
_MAX_MEMBER = 64 * 1024 * 1024
_MAX_DIRECTORY = 2 * 1024 * 1024
_MAX_RECORD = 2 * 1024 * 1024
_MAX_ENTRIES = 10_000
_MAX_ISSUES = 500
_CHUNK = 64 * 1024
_END = struct.Struct("<4s4H2LH")
_DEVICES = re.compile(r"(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])", re.ASCII | re.IGNORECASE)
_HASHES = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}
_NAME = re.compile(r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?", re.ASCII | re.IGNORECASE)
_TAG = re.compile(r"[a-z0-9_]+(?:\.[a-z0-9_]+)*", re.ASCII | re.IGNORECASE)
_NUMERIC_VERSION = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,12}){0,31}", re.ASCII)
_DATA_SCHEMES = {"purelib", "platlib", "headers", "scripts", "data"}


class _Incomplete(Exception):
    """Only raise with a static code, never input data."""


def _entry_count(data):
    # ZipFile constructs an object for every central-directory entry on open.
    # Bound its input first (PKWARE APPNOTE 4.3.15–16, classic single-disk ZIP).
    end = len(data) - _END.size
    if end < 20 or not data.startswith(b"PK\x03\x04"):
        raise _Incomplete("invalid_wheel_archive")
    signature, disk, start, here, total, size, offset, comment = _END.unpack_from(data, end)
    if (signature != b"PK\x05\x06" or disk or start or here != total or comment or
            size + offset != end or data[end - 20:end - 16] == b"PK\x06\x07"):
        raise _Incomplete("unsupported_wheel_archive")
    if total > _MAX_ENTRIES or size > _MAX_DIRECTORY:
        raise _Incomplete("wheel_directory_limit")
    return total, offset


def _validate_path(name, namespace, *, directory=False):
    # Be conservative about aliases across case-insensitive Windows installs.
    parts = name.split("/")
    if (not name.isprintable() or len(name) > 512 or len(parts) > 24 or
            any(char in name for char in '\\:*?"<>|')):
        raise _Incomplete("unsupported_wheel_path")
    for end, part in enumerate(parts, 1):
        if (not part or part.endswith((" ", ".")) or len(part) > 255 or
                _DEVICES.fullmatch(part.split(".", 1)[0].rstrip(" "))):
            raise _Incomplete("unsupported_wheel_path")
        prefix = "/".join(parts[:end])
        key = unicodedata.normalize("NFC", prefix).casefold()
        identity = (prefix, directory or end < len(parts))
        if namespace.setdefault(key, identity) != identity:
            raise _Incomplete("ambiguous_wheel_paths")
        if len(namespace) > 4 * _MAX_ENTRIES:
            raise _Incomplete("wheel_directory_limit")


def _members(archive, count, data_end):
    if len(archive.infolist()) != count:
        raise _Incomplete("invalid_wheel_directory")
    files, namespace, names, offsets = {}, {}, set(), set()
    expanded = compressed = 0
    for info in archive.infolist():
        name = info.filename
        if name != info.orig_filename or name in names:
            raise _Incomplete("ambiguous_wheel_paths")
        if not 0 <= info.header_offset < data_end or info.header_offset in offsets:
            raise _Incomplete("invalid_wheel_directory")
        names.add(name)
        offsets.add(info.header_offset)
        directory = info.is_dir()
        _validate_path(name.removesuffix("/"), namespace, directory=directory)
        kind = stat.S_IFMT(info.external_attr >> 16)
        if (kind not in (0, stat.S_IFDIR if directory else stat.S_IFREG) or
                (directory and info.file_size) or info.flag_bits & 1 or
                (not name.isascii() and not info.flag_bits & 0x800) or
                info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
            raise _Incomplete("unsupported_wheel_member")
        if info.compress_type == zipfile.ZIP_STORED and info.compress_size != info.file_size:
            raise _Incomplete("invalid_wheel_member_length")
        compressed += info.compress_size
        if compressed > data_end:
            raise _Incomplete("invalid_wheel_directory")
        expanded += info.file_size
        if info.file_size > _MAX_MEMBER or expanded > _MAX_EXPANDED:
            raise _Incomplete("wheel_expansion_limit")
        if not directory:
            files[name] = info
    return files


def _record_name(files):
    roots = {name.split("/", 1)[0] for name in files if name.split("/", 1)[0].endswith(".dist-info")}
    if len(roots) != 1:
        raise _Incomplete("missing_or_ambiguous_wheel_metadata")
    root, = roots
    record = f"{root}/RECORD"
    if record not in files or files[record].file_size > _MAX_RECORD:
        raise _Incomplete("wheel_record_unavailable")
    if record + ".jws" in files or record + ".p7s" in files:
        raise _Incomplete("unsupported_wheel_signatures")
    return record


def _member_chunks(archive, info):
    # ZipFile.read() may inflate much more than the declared member size before
    # clipping its result. Limit input and output per call through ZipExtFile.
    length = 0
    with archive.open(info) as stream:
        while chunk := stream.read(_CHUNK):
            length += len(chunk)
            yield chunk
    if length != info.file_size:
        raise _Incomplete("invalid_wheel_member_length")


def _read_metadata(archive, files, record):
    root = record.rsplit("/", 1)[0]
    metadata = {}
    for leaf, fields in (("WHEEL", ("Wheel-Version",)), ("METADATA", ("Metadata-Version", "Name", "Version"))):
        path = f"{root}/{leaf}"
        if path not in files or files[path].file_size > _MAX_RECORD:
            raise _Incomplete("wheel_metadata_unavailable")
        headers = BytesHeaderParser().parsebytes(b"".join(_member_chunks(archive, files[path])))
        if headers.defects or any(len(headers.get_all(key, [])) != 1 or not str(headers[key]).strip() for key in fields):
            raise _Incomplete("invalid_wheel_metadata")
        if leaf == "WHEEL" and headers["Wheel-Version"] != "1.0":
            raise _Incomplete("unsupported_wheel_version")
        metadata[leaf] = headers
    return metadata


def _canonical_name(raw):
    return re.sub(r"[-_.]+", "-", raw).lower()


def _numeric_version(raw):
    if not _NUMERIC_VERSION.fullmatch(raw):
        return None
    parts = [int(part) for part in raw.split(".")]
    while len(parts) > 1 and not parts[-1]:
        parts.pop()
    return parts


def _different_versions(left, right):
    left = _numeric_version(left)
    right = _numeric_version(right)
    # Compare versions with an unambiguous interpretation without requiring a
    # PEP 440 library or guessing about historical wheel naming conventions.
    return left is not None and right is not None and left != right


def _wheel_filename(path):
    parts = path.stem.split("-")
    if (len(parts) not in {5, 6} or not _NAME.fullmatch(parts[0]) or not parts[1] or
            not all(_TAG.fullmatch(part) for part in parts[-3:])):
        # A pinned archive may be stored locally under an arbitrary filename.
        return None
    if len(parts) == 6 and not re.fullmatch(r"[0-9][a-zA-Z0-9_]*", parts[2]):
        return None
    return parts[:2], parts[2] if len(parts) == 6 else None, parts[-3:]


def _tag_mismatch(declared, filename_tags):
    if not declared:
        return False
    groups = [set(part.lower().split(".")) for part in filename_tags]
    expected_count = len(groups[0]) * len(groups[1]) * len(groups[2])
    expanded = {str(tag).strip().lower() for tag in declared}
    for tag in expanded:
        parts = tag.split("-")
        if len(parts) != 3 or any(part not in group for part, group in zip(parts, groups)):
            return True
    return len(expanded) != expected_count


def _mismatch(issues, code, name):
    if len(issues) >= _MAX_ISSUES:
        raise _Incomplete("wheel_issue_limit")
    issues.append({"status": "mismatch", "code": code, "path": redact_credentials(name)})


def _check_identity(path, record, metadata, issues):
    root = record.rsplit("/", 1)[0]
    dist = root.removesuffix(".dist-info")
    name, separator, version = dist.rpartition("-")
    wheel = metadata["WHEEL"]
    package = metadata["METADATA"]
    if separator:
        if (_canonical_name(name) != _canonical_name(str(package["Name"]).strip()) or
                _different_versions(version, str(package["Version"]).strip())):
            _mismatch(issues, "wheel_metadata_identity_mismatch", f"{root}/METADATA")
    filename = _wheel_filename(path)
    if filename is not None:
        (filename_name, filename_version), build, tags = filename
        if (not separator or _canonical_name(name) != _canonical_name(filename_name)
                or _different_versions(version, filename_version)):
            _mismatch(issues, "wheel_filename_identity_mismatch", root)
        if _tag_mismatch(wheel.get_all("Tag"), tags):
            _mismatch(issues, "wheel_filename_tag_mismatch", f"{root}/WHEEL")
        builds = wheel.get_all("Build", [])
        if builds and [str(value).strip() for value in builds] != [build]:
            _mismatch(issues, "wheel_filename_build_mismatch", f"{root}/WHEEL")


def _install_key(path):
    return unicodedata.normalize("NFC", path).casefold()


def _check_install_layout(files, record, wheel, issues):
    root = record.rsplit("/", 1)[0]
    data = root.removesuffix(".dist-info") + ".data"
    root_is_pure = str(wheel.get("Root-Is-Purelib", "")).strip().lower()
    library = {"true": "purelib", "false": "platlib"}.get(root_is_pure)
    # RECORD itself also occupies a destination even though its hash is omitted.
    root_paths = {_install_key(name) for name in (*files, record) if not name.split("/", 1)[0].endswith(".data")}
    root_directories = set()
    for path in root_paths:
        while "/" in path:
            path = path.rsplit("/", 1)[0]
            root_directories.add(path)
    for name in sorted(files):
        folder, _, local_path = name.partition("/")
        if not folder.endswith(".data") or not local_path:
            continue
        scheme, _, destination = local_path.partition("/")
        if folder != data or scheme not in _DATA_SCHEMES or not destination:
            _mismatch(issues, "wheel_invalid_data_install_scheme", name)
        elif scheme == library:
            target = _install_key(destination)
            ancestors = [target]
            while "/" in target:
                target = target.rsplit("/", 1)[0]
                ancestors.append(target)
            if ancestors[0] in root_directories or any(parent in root_paths for parent in ancestors):
                _mismatch(issues, "wheel_install_destination_collision", name)


def _records(raw, record):
    reader = csv.reader(StringIO(raw.decode("utf-8"), newline=""), strict=True)
    records, namespace = {}, {}
    self_listed = False
    for index, row in enumerate(reader, 1):
        if index > _MAX_ENTRIES or len(row) != 3:
            raise _Incomplete("invalid_wheel_record")
        name, digest, size = row
        _validate_path(name, namespace)
        if name == record:
            if self_listed or digest or size:
                raise _Incomplete("invalid_wheel_record")
            self_listed = True
            continue
        if name in records:
            raise _Incomplete("duplicate_wheel_record")
        algorithm, _, encoded = digest.partition("=")
        if algorithm not in _HASHES or not re.fullmatch(r"[a-zA-Z0-9_-]{43,86}", encoded):
            raise _Incomplete("unsupported_wheel_record_hash")
        decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        if (len(decoded) != _HASHES[algorithm]().digest_size or
                base64.urlsafe_b64encode(decoded).rstrip(b"=") != encoded.encode("ascii")):
            raise _Incomplete("invalid_wheel_record_hash")
        if not re.fullmatch(r"[0-9]{1,12}", size):
            raise _Incomplete("missing_or_invalid_wheel_record_size")
        records[name] = (algorithm, decoded, int(size))
    if not self_listed:
        raise _Incomplete("wheel_record_self_entry_missing")
    return records


def _compare(archive, files, records, issues):
    verified = 0
    for name in sorted(files.keys() - records.keys()):
        _mismatch(issues, "wheel_record_unlisted_file", name)
    for name in sorted(records.keys() - files.keys()):
        _mismatch(issues, "wheel_record_missing_file", name)
    for name in sorted(files.keys() & records.keys()):
        algorithm, digest, size = records[name]
        hasher = _HASHES[algorithm]()
        length = 0
        for chunk in _member_chunks(archive, files[name]):
            length += len(chunk)
            hasher.update(chunk)
        if length != size:
            _mismatch(issues, "wheel_record_size_mismatch", name)
        if hasher.digest() != digest:
            _mismatch(issues, "wheel_record_hash_mismatch", name)
        elif length == size:
            verified += 1
    return verified


def audit_wheel(path: Path | None, expected_sha256: str | None):
    """Require a separately trusted pin. RECORD alone cannot authenticate a wheel."""
    issues = []
    verified = 0
    try:
        if not isinstance(expected_sha256, str) or not re.fullmatch("[a-fA-F0-9]{64}", expected_sha256):
            raise _Incomplete("missing_or_invalid_wheel_digest")
        if path is None or path.suffix.lower() != ".whl" or path.drive.startswith("\\\\"):
            raise _Incomplete("expected_wheel_file")
        try:
            data = read_regular(path, _MAX_ARCHIVE)
        except (OSError, ValueError):
            raise _Incomplete("wheel_unavailable") from None
        if hashlib.sha256(data).hexdigest() != expected_sha256.lower():
            issues.append({"status": "mismatch", "code": "wheel_digest_mismatch"})
        else:
            count, data_end = _entry_count(data)
            with zipfile.ZipFile(BytesIO(data)) as archive:
                files = _members(archive, count, data_end)
                record = _record_name(files)
                records = _records(b"".join(_member_chunks(archive, files.pop(record))), record)
                verified = _compare(archive, files, records, issues)
                metadata = _read_metadata(archive, files, record)
                _check_identity(path, record, metadata, issues)
                _check_install_layout(files, record, metadata["WHEEL"], issues)
    except _Incomplete as error:
        issues.append({"status": "incomplete", "code": str(error)})
    except (OSError, EOFError, ValueError, RuntimeError, csv.Error, struct.error,
            zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error):
        issues.append({"status": "incomplete", "code": "invalid_wheel_input"})
    status = "blocked" if any(item["status"] == "mismatch" for item in issues) else (
        "incomplete" if issues else "passed")
    return {"version": 1, "status": status, "verified_files": verified, "issues": issues}
