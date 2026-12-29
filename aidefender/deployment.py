"""Review local build outputs and archive members without extracting or running them."""

from contextlib import contextmanager
import gzip
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import stat
import tarfile
import zipfile

from .fileio import is_link, open_regular, read_regular
from .image_archive import _BoundedTar, MAX_MEMBERS
from .model import Finding
from .scan_control import checkpoint
from .secrets import secret_matches
from .tool_files import ToolError
from .tool_rules import ToolRun


BUILD_FOLDERS = {"build", "dist", "out"}
_ARCHIVES = (".zip", ".whl", ".war", ".ear", ".tar", ".tar.gz", ".tgz")
_DUMPS = re.compile(r"(?:db|database|dump|backup|pg_dump|mysql)(?:[._-].*)?\.sql(?:\.gz)?\Z")
_NPM_AUTH = re.compile(r"(?:/{2}[^\s=]+:)?(?:_authToken|_auth|_password)\s*=\s*(.+)")
_MAX_CONTENT = 2 * 1024**2
_MAX_ARCHIVE = 512 * 1024**2
_MAX_FILES = 4000
_MAX_ARCHIVES = 12


def _read_prefix(stream, amount):
    remaining = amount
    data = bytearray()
    while remaining:
        part = stream.read(min(remaining, 256 * 1024))
        if not part:
            break
        data.extend(part)
        remaining -= len(part)
    return bytes(data)


@contextmanager
def _read_tar(stream):
    head = stream.read(2)
    stream.seek(0)
    if head == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=stream) as decoded, tarfile.open(fileobj=_BoundedTar(decoded), mode="r:") as archive:
            yield archive
    else:
        with tarfile.open(fileobj=_BoundedTar(stream), mode="r:") as archive:
            yield archive


def is_archive(path):
    return path.name.lower().endswith(_ARCHIVES)


def _path(name):
    name = name.replace("\\", "/").removeprefix("./")
    parts = PurePosixPath(name).parts
    if not parts or name.startswith("/") or len(name) > 1024 or any(
        item in {"..", "."} or ":" in item or not item.isprintable() for item in parts
    ):
        raise ValueError("invalid artifact member")
    return PurePosixPath(*parts)


def _inspect(display, name, size, read):
    filename = name.name.lower()
    env = (filename == ".env" or filename.startswith(".env.")) and not filename.endswith(
        (".example", ".sample", ".template", ".dist")
    )
    if env or filename in {"credentials.json", "id_rsa", "id_ed25519", "id_ecdsa"} or filename.endswith((".p12", ".pfx")):
        return Finding("ARTIFACT-CREDENTIAL-FILE", "high", display, 1,
                       "The artifact contains a file commonly used to store credentials.",
                       "Exclude it from the build. Rotate any credentials that were distributed.")
    if ".git" in name.parts or _DUMPS.fullmatch(filename) or filename.endswith((".dump", ".sqlbak", ".bak")):
        return Finding("ARTIFACT-PRIVATE-DATA", "medium", display, 1,
                       "The artifact contains Git history, a backup or a probable database dump.",
                       "Build the release from an explicit list of permitted files.")
    if filename == ".npmrc" or filename.endswith(".pth"):
        text = read(min(size, _MAX_CONTENT)).decode("utf-8-sig")
        for line, content in enumerate(text.splitlines(), 1):
            if filename.endswith(".pth") and content.startswith(("import ", "import\t")):
                return Finding("ARTIFACT-PYTHON-STARTUP-CODE", "medium", display, line,
                               "A packaged Python path file contains a statement that runs during site initialization.",
                               "Review the startup statement and replace it with a plain path entry where possible.")
            if filename == ".npmrc" and (match := _NPM_AUTH.fullmatch(content.strip())):
                value = match[1].strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                    value = value[1:-1]
                if re.fullmatch(r"[A-Za-z0-9._+/=-]{8,}", value):
                    return Finding("ARTIFACT-NPM-REGISTRY-CREDENTIAL", "high", display, line,
                                   "A packaged npm configuration contains a literal registry credential candidate.",
                                   "Exclude the credential from the build and inject it only when needed. Rotate it if distributed.")
        return None
    source_map = filename.endswith((".js.map", ".mjs.map", ".css.map"))
    if source_map or filename.endswith((".js", ".mjs", ".cjs", ".html", ".json", ".txt", ".pem", ".key", ".yaml", ".yml")):
        # Keep a bounded prefix. For large minified bundles this is partial coverage.
        data = read(min(size, _MAX_CONTENT))
        text = data.decode("utf-8-sig", errors="replace")
        if next(secret_matches(text), None) is not None:
            return Finding("ARTIFACT-EMBEDDED-SECRET", "high", display, 1,
                           "The artifact contains text matching a recognizable credential format.",
                           "Remove the value, rebuild the artifact, and rotate any genuine credential.")
        if source_map and '"sourcesContent"' in text:
            try:
                contents = json.loads(text).get("sourcesContent")
            except (AttributeError, ValueError, RecursionError):
                return None
            if isinstance(contents, list) and any(isinstance(item, str) and item for item in contents):
                return Finding("ARTIFACT-CLIENT-SOURCE-MAP", "low", display, 1,
                               "A source map in the artifact includes source text.",
                               "Store maps separately for diagnostics when they are not intended for public delivery.")
    return None


class DeploymentAudit:
    def __init__(self, remaining_paths=None):
        self.remaining_paths = remaining_paths
        self.findings = {}
        self.inputs = 0
        self.omitted = False
        self.read_budget = 32 * 1024**2
        self.files = 0
        self.archives = 0

    def directory(self, root, build):
        def skipped(_error):
            self.omitted = True

        visited = 0
        for current, dirs, files in os.walk(build, followlinks=False, onerror=skipped):
            checkpoint()
            current = Path(current)
            visited += len(dirs) + len(files)
            if visited > 2 * _MAX_FILES:
                self.omitted = True
                return
            for name in sorted(dirs):
                child = current / name
                try:
                    if is_link(child.lstat()):
                        dirs.remove(name)
                        self.omitted = True
                    elif name == ".git":
                        dirs.remove(name)
                        self.git_directory(child.relative_to(root).as_posix())
                except OSError:
                    self.omitted = True
            dirs.sort()
            for name in sorted(files):
                checkpoint()
                if self.files >= _MAX_FILES or self.read_budget <= 0:
                    self.omitted = True
                    return
                path = current / name
                relative = path.relative_to(root).as_posix()
                try:
                    if not path.resolve().is_relative_to(root):
                        raise ValueError("build output escaped the project")
                    info = path.lstat()
                    if is_archive(path) and not is_link(info):
                        self.archive(path, relative, info)
                    else:
                        self.file(path, relative, info)
                except (OSError, RuntimeError, ValueError):
                    self.omitted = True

    def git_directory(self, relative):
        self.inputs += 1
        try:
            self._record(relative, _path(relative), 0, lambda _size: b"")
        except ValueError:
            self.omitted = True

    def _record(self, path, name, size, reader):
        self.files += 1
        if self.files > _MAX_FILES:
            raise ValueError("artifact entry budget")

        def read(amount):
            if amount > self.read_budget:
                raise ValueError("artifact byte budget")
            data = reader(amount)
            self.read_budget -= len(data)
            if amount < size:
                self.omitted = True
            return data

        item = _inspect(path, name, size, read)
        if item is not None:
            # One concise row for a whole Git directory. Repeated image-layer paths merge.
            if ".git" in name.parts:
                prefix = path.partition("!/")[0] + "!/" if "!/" in path else ""
                git_root = PurePosixPath(*name.parts[:name.parts.index(".git") + 1])
                item = Finding(item.rule, item.severity, prefix + git_root.as_posix(), 1, item.message, item.remediation)
            self.findings[(item.rule, item.path)] = item

    def file(self, path, relative, info):
        self.inputs += 1
        try:
            if is_link(info) or not stat.S_ISREG(info.st_mode):
                raise ValueError("linked build file")
            self._record(relative, _path(relative), info.st_size,
                         lambda amount: self._prefix(path, info, amount))
            if self.remaining_paths is not None:
                self.remaining_paths.discard(relative)
        except (OSError, ValueError):
            self.omitted = True

    @staticmethod
    def _prefix(path, info, amount):
        if info.st_size <= amount:
            return read_regular(path, amount, info)
        with open_regular(path, info.st_size, info) as (stream, _):
            return stream.read(amount)

    def archive(self, path, relative, info, *, image=False):
        self.inputs += 1
        self.archives += 1
        try:
            if self.archives > _MAX_ARCHIVES or info.st_size > _MAX_ARCHIVE:
                raise ValueError("archive limit")
            with open_regular(path, _MAX_ARCHIVE, info) as (stream, _):
                if path.name.lower().endswith((".zip", ".whl", ".war", ".ear")):
                    with zipfile.ZipFile(stream) as archive:
                        for member in archive.infolist():
                            checkpoint()
                            if member.is_dir():
                                continue
                            if stat.S_ISLNK(member.external_attr >> 16):
                                self.omitted = True
                                continue
                            name = _path(member.filename)
                            with archive.open(member) as content:
                                self._record(relative + "!/" + name.as_posix(), name, member.file_size, content.read)
                else:
                    with _read_tar(stream) as archive:
                        self._tar(relative, archive, image=image)
            if self.remaining_paths is not None:
                self.remaining_paths.discard(relative)
        except (OSError, ValueError, EOFError, RuntimeError, NotImplementedError, tarfile.TarError, ToolError, zipfile.BadZipFile):
            self.omitted = True

    def _tar(self, relative, archive, *, image=False):
        count = 0
        size = 0
        for member in archive:
            checkpoint()
            count += 1
            size += member.size
            if count > MAX_MEMBERS or size > 768 * 1024**2:
                raise ValueError("tar entry budget")
            if member.isdir():
                continue
            if member.issym() or member.islnk():
                # No link targets are opened.
                continue
            if member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE} or member.sparse is not None:
                self.omitted = True
                continue
            name = _path(member.name)
            with archive.extractfile(member) as content:
                if image and (name.name == "layer.tar" or name.parts[:2] == ("blobs", "sha256")):
                    prefix = content.read(32)
                    content.seek(0)
                    if name.name != "layer.tar" and prefix.lstrip().startswith(b"{"):
                        continue
                    try:
                        with _read_tar(content) as layer:
                            self._tar(relative, layer)
                    except tarfile.ReadError:
                        self.omitted = True
                    continue
                self._record(relative + "!/" + name.as_posix(), name, member.size,
                             lambda amount: _read_prefix(content, amount))

    def analyze(self):
        findings = list(self.findings.values())
        return (ToolRun("deployment", "incomplete" if self.omitted else "completed", self.inputs, len(findings),
                        "deployment_partial" if self.omitted else ""), findings)
