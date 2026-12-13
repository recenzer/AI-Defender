"""Recognize and stage bounded Docker and OCI image archives without unpacking layers."""

import hashlib
import json
from pathlib import PurePosixPath
import re
from shutil import copyfileobj
import tarfile

from .fileio import copy_regular, open_regular
from .tool_files import ToolError


IMAGE_LIMIT = 1024**3
MAX_MEMBERS = 4096
MAX_HEADER = 1024**2
_BLOB = re.compile(r"blobs/sha256/[a-f0-9]{64}\Z")
_DOCKER_PATH = re.compile(r"[a-zA-Z0-9._/-]{1,240}\Z")
_MARKERS = {"manifest.json", "oci-layout", "index.json"}


class _BoundedTar:
    def __init__(self, stream):
        self.stream = stream
        self.remaining = 8 * MAX_HEADER

    def tell(self):
        return self.stream.tell()

    def seek(self, offset, whence=0):
        return self.stream.seek(offset, whence)

    def seekable(self):
        return self.stream.seekable()

    def readable(self):
        return True

    def read(self, size):
        if not 0 <= size <= MAX_HEADER or self.remaining is not None and size > self.remaining:
            raise ToolError("image_format")
        data = self.stream.read(size)
        if self.remaining is not None:
            self.remaining -= len(data)
        return data


def _member_name(name):
    return name.removeprefix("./")


def is_image_archive(path, info):
    found = set()
    try:
        with open_regular(path, info.st_size, info) as (stream, _):
            with tarfile.open(fileobj=_BoundedTar(stream), mode="r:") as archive:
                for index, member in enumerate(archive):
                    if index >= MAX_MEMBERS:
                        break
                    name = _member_name(member.name)
                    if name in _MARKERS:
                        found.add(name)
                    if "manifest.json" in found or "oci-layout" in found:
                        return True
    except (tarfile.TarError, ToolError, UnicodeError):
        return False
    return False


def _members(archive):
    members = {}
    for index, member in enumerate(archive):
        if index >= MAX_MEMBERS:
            raise ToolError("image_format")
        name = _member_name(member.name)
        if member.isdir():
            continue
        if (member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE} or member.sparse is not None or name in members
                or not _DOCKER_PATH.fullmatch(name) or name.startswith("/")
                or any(segment in {"", ".", ".."} for segment in name.split("/"))):
            raise ToolError("image_format")
        members[name] = member
    return members


def _json(archive, member):
    if member.size > MAX_HEADER:
        raise ToolError("image_format")
    with archive.extractfile(member) as stream:
        return json.load(stream)


def _docker_input(archive, members):
    manifest = _json(archive, members["manifest.json"])
    if not isinstance(manifest, list) or len(manifest) != 1:
        raise ToolError("image_format")
    image = manifest[0]
    layers = image["Layers"]
    if not isinstance(layers, list) or not layers:
        raise ToolError("image_format")
    for item in [image["Config"], *layers]:
        if not isinstance(item, str) or item not in members:
            raise ToolError("image_format")


def _oci_input(archive, members, root):
    layout = _json(archive, members["oci-layout"])
    index = _json(archive, members["index.json"])
    if layout["imageLayoutVersion"] != "1.0.0" or len(index["manifests"]) != 1:
        raise ToolError("image_format")
    desc = index["manifests"][0]

    def blob(descriptor):
        digest = descriptor["digest"]
        name = "blobs/" + digest.replace(":", "/", 1)
        if not _BLOB.fullmatch(name) or members[name].size != descriptor["size"]:
            raise ToolError("image_format")
        return name

    manifest_name = blob(desc)
    manifest = _json(archive, members[manifest_name])
    sources = {"oci-layout", "index.json", manifest_name, blob(manifest["config"]),
               *(blob(item) for item in manifest["layers"])}
    for name in sorted(sources):
        path = root.joinpath(*PurePosixPath(name).parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        with archive.extractfile(members[name]) as src, path.open("xb") as dst:
            copyfileobj(src, dst, 1024 * 1024)
        if name.startswith("blobs/"):
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != path.name:
                    raise ToolError("image_format")


def stage_archive(path, info, scratch):
    """Return a relative input so OCI paths work with the Windows Trivy parser."""
    staged = scratch / "image.tar"
    copy_regular(path, staged, IMAGE_LIMIT, info)
    try:
        with staged.open("rb") as stream:
            reader = _BoundedTar(stream)
            with tarfile.open(fileobj=reader, mode="r:") as archive:
                members = _members(archive)
                reader.remaining = None
                if "manifest.json" in members:
                    _docker_input(archive, members)
                    return staged.name
                _oci_input(archive, members, scratch / "oci")
                return "oci"
    except (AttributeError, KeyError, OSError, TypeError, ValueError, RecursionError, tarfile.TarError):
        raise ToolError("image_format") from None
