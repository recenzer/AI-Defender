"""Read selected local Git objects without checkout, filters or network fetches."""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import re
import stat
import subprocess
from threading import Event, Timer
from time import monotonic

from .fileio import is_link, read_regular
from .process_env import system_process_env
from .secrets import secret_matches

_OID = rb"(?:[0-9a-f]{40}|[0-9a-f]{64})"
_HEADER = re.compile(rb"(" + _OID + rb") (blob|commit|tag|tree) ([0-9]{1,20})\n\Z")
_REF_OBJECT = re.compile(_OID + rb"\n\Z")
_MAX_OBJECTS = 50_000
_MAX_OBJECT_BYTES = 1024 * 1024
_MAX_CONTENT_BYTES = 128 * 1024 * 1024
_MAX_METADATA_ENTRIES = 200_000
_MAX_FINDINGS = 1000
_TIME_SECONDS = 45


class _Incomplete(Exception):
    pass


def _check_time(deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise _Incomplete("time_limit")
    return remaining


def _entry(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if is_link(info) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise _Incomplete("unsupported_metadata")
    return info


def _directory(path):
    info = _entry(path)
    if not info or not stat.S_ISDIR(info.st_mode):
        raise _Incomplete("unsupported_repository")
    return path


def _inspect_metadata(root, deadline, gaps):
    objects = _directory(root / "objects")
    for relative in ("commondir", "config.worktree", "info/grafts", "objects/info/alternates",
                     "objects/info/http-alternates"):
        # Inspect the directory before resolving a nested exclusion.
        path = root / relative
        if _entry(path.parent) and _entry(path):
            raise _Incomplete("unsupported_metadata")
    if _entry(root / "shallow"):
        gaps.add("shallow_history")
    for name in ("HEAD", "config", "packed-refs", "shallow"):
        info = _entry(root / name)
        if (info and not stat.S_ISREG(info.st_mode)) or (name in ("HEAD", "config") and not info):
            raise _Incomplete("unsupported_repository")

    trees = [objects]
    for name in ("refs", "reftable"):
        if _entry(root / name):
            trees.append(_directory(root / name))
    count = 0
    while trees:
        _check_time(deadline)
        with os.scandir(trees.pop()) as children:
            for entry in children:
                count += 1
                if count > _MAX_METADATA_ENTRIES:
                    raise _Incomplete("metadata_limit")
                info = entry.stat(follow_symlinks=False)
                if is_link(info):
                    raise _Incomplete("unsupported_metadata")
                if stat.S_ISDIR(info.st_mode):
                    trees.append(Path(entry.path))
                elif not stat.S_ISREG(info.st_mode):
                    raise _Incomplete("unsupported_metadata")
                elif entry.name.endswith(".promisor"):
                    gaps.add("partial_history")


class _Git:
    def __init__(self, executable, directory, deadline):
        self.deadline = deadline
        self.directory = directory
        self.argv = [str(executable), "--no-replace-objects", "--no-lazy-fetch", f"--git-dir={directory}",
                     "--bare", "--no-pager"]
        self.env = {key: value for key, value in system_process_env().items() if not key.upper().startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="",
                        GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", LC_ALL="C")

    @contextmanager
    def process(self, *args, input_pipe=False):
        remaining = _check_time(self.deadline)
        expired = Event()
        with subprocess.Popen([*self.argv, *args], cwd=self.directory, env=self.env,
                              stdin=subprocess.PIPE if input_pipe else subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
            def terminate():
                expired.set()
                try:
                    if child.poll() is None:
                        child.kill()
                except OSError:
                    pass

            timer = Timer(remaining, terminate)
            timer.daemon = True
            timer.start()
            try:
                yield child
                if child.wait() != 0:
                    raise _Incomplete("git_command_failed")
            except (OSError, _Incomplete):
                if expired.is_set():
                    raise _Incomplete("time_limit") from None
                raise
            finally:
                timer.cancel()
                if child.poll() is None:
                    child.kill()

    def supports_no_lazy_fetch(self):
        try:
            with self.process("--version") as child:
                child.stdout.read(256)
            return True
        except _Incomplete as error:
            if str(error) != "git_command_failed":
                raise
            # Git 2.43 rejects the global flag. Only scan complete repositories in that case.
            self.argv.remove("--no-lazy-fetch")
            return False

    def config_check(self, gaps):
        path = self.directory / "config"
        read_regular(path, 1024 * 1024)
        with self.process("config", "--no-includes", "--file", str(path), "--name-only", "--null", "--list") as child:
            data = child.stdout.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024 or (data and not data.endswith(b"\0")):
                raise _Incomplete("invalid_git_output")
            for key in data.lower().split(b"\0"):
                if key.startswith((b"include.", b"includeif.")) or key in (
                        b"extensions.worktreeconfig", b"extensions.objectstorage", b"core.worktree"):
                    raise _Incomplete("unsupported_metadata")
                if key == b"extensions.partialclone" or (key.startswith(b"remote.") and key.endswith(b".promisor")):
                    gaps.add("partial_history")

    def objects(self, gaps):
        objects = {}
        try:
            with self.process("rev-list", "--objects", "--all", "--single-worktree", "--no-object-names",
                              "--missing=error") as child:
                while line := child.stdout.readline(72):
                    _check_time(self.deadline)
                    if not _REF_OBJECT.fullmatch(line):
                        raise _Incomplete("invalid_git_output")
                    if len(objects) == _MAX_OBJECTS and line[:-1] not in objects:
                        raise _Incomplete("object_count_limit")
                    objects[line[:-1]] = None
        except _Incomplete as error:
            gaps.add(str(error))
        return objects


def _describe(pipe, oid):
    record = _HEADER.fullmatch(pipe.readline(105))
    if not record or record[1] != oid:
        raise _Incomplete("object_unavailable")
    return record[2].decode("ascii"), int(record[3])


def _exchange(child, verb, oid):
    child.stdin.write(verb + b" " + oid + b"\n")
    child.stdin.flush()
    return _describe(child.stdout, oid)


def _text(kind, body):
    if kind in ("commit", "tag"):
        _, separator, body = body.partition(b"\n\n")
        if not separator:
            # An empty message may have no separator; there is no message to inspect.
            return ""
    if body.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return body.decode("utf-32")
    if body.startswith((b"\xff\xfe", b"\xfe\xff")):
        return body.decode("utf-16")
    return body.decode("utf-8-sig", errors="surrogateescape")


def _scan_objects(git, objects, report, gaps):
    remaining = _MAX_CONTENT_BYTES
    with git.process("cat-file", "--batch-command", input_pipe=True) as child:
        for oid in objects:
            _check_time(git.deadline)
            kind, size = _exchange(child, b"info", oid)
            if kind == "tree":
                continue
            if size > _MAX_OBJECT_BYTES:
                gaps.add("object_size_limit")
                continue
            if size > remaining:
                raise _Incomplete("content_limit")
            if _exchange(child, b"contents", oid) != (kind, size):
                raise _Incomplete("invalid_git_output")
            raw = child.stdout.read(size)
            if len(raw) != size or child.stdout.read(1) != b"\n":
                raise _Incomplete("object_unavailable")
            remaining -= size
            try:
                text = _text(kind, raw)
            except UnicodeDecodeError:
                gaps.add("unsupported_encoding")
                continue
            report["scanned_objects"] += 1
            for line, rule in secret_matches(text):
                if len(report["findings"]) == _MAX_FINDINGS:
                    raise _Incomplete("finding_limit")
                report["findings"].append({"rule": rule, "severity": "high", "object": oid.decode("ascii"),
                                           "kind": kind, "line": line})
        child.stdin.close()


def scan_git_history(repository: Path, git_binary: Path):
    """Scan local refs of a stable ordinary checkout or bare repository."""
    report = {"version": 1, "status": "incomplete", "reachable_objects": 0, "scanned_objects": 0, "findings": []}
    gaps = set()
    deadline = monotonic() + _TIME_SECONDS
    try:
        if not git_binary.is_absolute() or not git_binary.is_file() or (
                os.name == "nt" and git_binary.suffix.lower() != ".exe"):
            raise _Incomplete("trusted_git_required")
        repository = _directory(repository.absolute()).resolve(strict=True)
        candidate = repository / ".git"
        directory = _directory(candidate if _entry(candidate) else repository)
        _inspect_metadata(directory, deadline, gaps)
        git = _Git(git_binary.resolve(strict=True), directory, deadline)
        can_disable_lazy_fetch = git.supports_no_lazy_fetch()
        git.config_check(gaps)
        if not can_disable_lazy_fetch and "partial_history" in gaps:
            raise _Incomplete("partial_history")
        objects = git.objects(gaps)
        report["reachable_objects"] = len(objects)
        if objects:
            _scan_objects(git, objects, report, gaps)
        if not report["scanned_objects"] and not gaps:
            gaps.add("empty_history")
    except _Incomplete as error:
        gaps.add(str(error))
    except (OSError, ValueError, subprocess.SubprocessError):
        gaps.add("repository_unavailable")
    report["gaps"] = sorted(gaps)
    if not gaps:
        report["status"] = "blocked" if report["findings"] else "passed"
    return report
