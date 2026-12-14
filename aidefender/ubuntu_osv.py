"""Build bounded offline OSV inputs for the exact Ubuntu packages being checked."""

import json
from pathlib import PurePosixPath
import re
from time import monotonic
from zipfile import BadZipFile, ZipFile

from .fileio import open_regular
from .scan_control import checkpoint
from .tool_files import ToolError


# Limit inflated JSON, not the compressed ZIP size. OSV loads the selected ZIP
# into Go data structures and repeats advisory records in its JSON output.
MAX_SHARD_BYTES = 2 * 1024**2
MAX_MEMBER_BYTES = 256 * 1024
MAX_COMPRESSED_BYTES = 350_000_000
MAX_INFLATED_BYTES = 3 * 1024**3
MAX_MEMBERS = 100_000
MAX_SHARDS = 48
_ENTRY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.json\Z")


def _member_name(info):
    name = PurePosixPath(info.filename)
    if name.name != info.filename or not _ENTRY.fullmatch(name.name):
        raise ToolError("osv_ubuntu_database")
    return name.name


def _selected(data, targets):
    if not isinstance(data, dict) or not isinstance(data.get("affected"), list) or not isinstance(data.get("id"), str):
        raise ToolError("osv_ubuntu_database")
    affected = []
    for item in data["affected"]:
        package = item.get("package") if isinstance(item, dict) else None
        if not isinstance(package, dict):
            raise ToolError("osv_ubuntu_database")
        eco, name = (package.get(key) for key in ("ecosystem", "name"))
        if not isinstance(eco, str) or not isinstance(name, str):
            raise ToolError("osv_ubuntu_database")
        if (eco, name) in targets:
            affected.append(item)
    if not affected:
        return None
    data["affected"] = affected
    return json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _write_chunk(root, number, entries):
    if number >= MAX_SHARDS:
        raise ToolError("osv_ubuntu_limit")
    cache = root / str(number)
    archive_path = cache / "osv-scalibr" / "Ubuntu" / "all.zip"
    archive_path.parent.mkdir(parents=True)
    with ZipFile(archive_path, "w") as archive:
        for name, body in entries:
            archive.writestr(name, body)
    return cache


def ubuntu_chunks(source, scratch, packages, deadline):
    """Read the verified full database once and keep only relevant package records."""
    targets = {(eco, name) for eco, name, _ in packages}
    seen = set()
    chunks = []
    pending = []
    pending_bytes = 0
    inflated = 0
    try:
        with open_regular(source, MAX_COMPRESSED_BYTES) as (stream, _), ZipFile(stream) as archive:
            members = archive.infolist()
            if len(members) > MAX_MEMBERS:
                raise ToolError("osv_ubuntu_limit")
            for info in members:
                checkpoint()
                if monotonic() >= deadline:
                    raise ToolError("timeout")
                if info.is_dir():
                    continue
                name = _member_name(info)
                if name in seen:
                    raise ToolError("osv_ubuntu_database")
                seen.add(name)
                inflated += info.file_size
                if info.file_size > MAX_MEMBER_BYTES or inflated > MAX_INFLATED_BYTES:
                    raise ToolError("osv_ubuntu_limit")
                record = json.loads(archive.read(info))
                selected = _selected(record, targets)
                if selected is None:
                    continue
                if pending_bytes + len(selected) > MAX_SHARD_BYTES:
                    chunks.append(_write_chunk(scratch, len(chunks), pending))
                    pending = []
                    pending_bytes = 0
                pending.append((name, selected))
                pending_bytes += len(selected)
    except (OSError, ValueError, RuntimeError, BadZipFile, NotImplementedError):
        raise ToolError("osv_ubuntu_database") from None
    if not seen:
        raise ToolError("osv_ubuntu_database")
    if pending:
        chunks.append(_write_chunk(scratch, len(chunks), pending))
    return chunks


def compact_response(data, packages):
    """Keep package coverage and metadata needed by the common advisory merger."""
    if not isinstance(data.get("results"), list):
        raise ToolError("bad_output")
    reported = set()
    output = []
    try:
        for result in data["results"]:
            if not isinstance(result.get("packages"), list):
                raise ValueError
            for row in result["packages"]:
                pkg = row["package"]
                identity = (pkg["ecosystem"], pkg["name"], pkg["version"])
                if identity not in packages:
                    raise ValueError
                reported.add(identity)
                vulnerabilities = row.get("vulnerabilities", [])
                groups = row.get("groups", [])
                if not isinstance(vulnerabilities, list) or not isinstance(groups, list):
                    raise ValueError
                if vulnerabilities:
                    compact = []
                    for item in vulnerabilities:
                        entry = {key: item[key] for key in ("id", "aliases", "upstream") if key in item}
                        attrs = item.get("database_specific")
                        if isinstance(attrs, dict) and isinstance(attrs.get("severity"), str):
                            entry["database_specific"] = {"severity": attrs["severity"]}
                        compact.append(entry)
                    output.append({"package": dict(zip(("ecosystem", "name", "version"), identity)),
                                   "vulnerabilities": compact, "groups": groups})
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ToolError("bad_output") from None
    return output, len(reported)
