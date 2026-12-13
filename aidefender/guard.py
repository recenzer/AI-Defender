"""Defensive allowlist decisions for structured file operations.

Policy: {"version":1,"allow":[{"action":"read_file","paths":["src/**"]}]}
Request: {"action":"read_file","path":"src/main.py"}

The recognized actions are read_file, list_directory, and write_file. Rules use
case-sensitive, slash-separated relative paths. A rule can specify an exact path,
"directory/**" (including the directory itself), or "**" (the whole workspace).
The path "." denotes the workspace root and can only be requested for listing.
On Windows, potentially ambiguous filenames and reparse points are rejected.

This is a policy decision function. It never performs the requested operation.
The caller must validate what will actually execute, restrict ambient access, and
use a race-safe executor when other processes can modify its filesystem. Keep the
policy itself outside the authority of the program it governs.
"""

from __future__ import annotations

from base64 import b64encode
from hashlib import sha256
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .fileio import read_regular
from .secrets import secret_matches


_ACTIONS = frozenset({"read_file", "list_directory", "write_file"})
_RESERVED = re.compile(r"(?:con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])\Z")
_AMBIGUOUS_CHARS = frozenset('<>:"\\|?*~')
_CONTROL_PATHS = frozenset({
    ".agents", ".aws", ".azure", ".codex", ".git", ".gpg", ".gnupg", ".kube",
    ".ssh", ".envrc", ".netrc", ".npmrc", ".pypirc", "credentials.json", "secrets",
})
_CONTROL_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".jks", ".keystore")
_MAX_PATH = 2048
_MAX_PARTS = 64
_MAX_RULES = 256
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_ROUTE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z", re.ASCII)
_SHA256 = re.compile(r"[a-f0-9]{64}\Z", re.ASCII)
_MAX_SHARED_FILES = 32
_MAX_SHARED_FILE_BYTES = 128 * 1024
_MAX_SHARED_BYTES = 1024 * 1024

Parts = tuple[str, ...]
Rule = tuple[str, Parts, bool]


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: str


def _relative(value: object, *, root: bool) -> Parts | None:
    if type(value) is not str or len(value) > _MAX_PATH:
        return None
    if value == ".":
        return () if root else None
    parts = tuple(value.split("/"))
    if len(parts) > _MAX_PARTS:
        return None
    for part in parts:
        if not part or len(part) > 255 or part in {".", ".."} or part.endswith((" ", ".")):
            return None
        if any(c in _AMBIGUOUS_CHARS or ord(c) < 32 or 127 <= ord(c) <= 159 for c in part):
            return None
        if _RESERVED.fullmatch(part.split(".", 1)[0].rstrip(" ").casefold()):
            return None
    return parts


def _parse_policy(policy: object) -> tuple[Rule, ...] | None:
    if type(policy) is not dict or set(policy) != {"version", "allow"}:
        return None
    if type(policy["version"]) is not int or policy["version"] != 1:
        return None
    entries = policy["allow"]
    if type(entries) is not list or len(entries) > _MAX_RULES:
        return None
    rules = []
    for entry in entries:
        if type(entry) is not dict or set(entry) != {"action", "paths"}:
            return None
        action, paths = entry["action"], entry["paths"]
        if type(action) is not str or action not in _ACTIONS:
            return None
        if type(paths) is not list or not paths or len(paths) > _MAX_RULES - len(rules):
            return None
        for pattern in paths:
            if type(pattern) is not str:
                return None
            if pattern == "**":
                rules.append((action, (), True))
                continue
            recursive = pattern.endswith("/**")
            prefix = pattern[:-3] if recursive else pattern
            parts = _relative(prefix, root=action == "list_directory" and not recursive)
            if parts is None:
                return None
            rules.append((action, parts, recursive))
    return tuple(rules)


def _permitted(rules: tuple[Rule, ...], action: str, parts: Parts) -> bool:
    for rule_action, prefix, recursive in rules:
        if rule_action != action:
            continue
        if parts == prefix or (recursive and parts[:len(prefix)] == prefix):
            return True
    return False


def _sensitive(parts: Parts) -> bool:
    for part in parts:
        name = part.casefold()
        if name in _CONTROL_PATHS or name == ".env" or name.startswith(".env."):
            return True
        if name.endswith(_CONTROL_SUFFIXES) or next(secret_matches(part), None) is not None:
            return True
    return False


def _is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE)


def _workspace_root(workspace: Path) -> Path | None:
    try:
        info = workspace.lstat()
        if not stat.S_ISDIR(info.st_mode) or _is_link(info):
            return None
        return workspace.resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError, AttributeError):
        return None


def _inspect(action: str, root: Path, parts: Parts, rules: tuple[Rule, ...]) -> Decision:
    candidate = root
    exists = True
    for index, part in enumerate(parts):
        candidate = candidate / part
        leaf = index == len(parts) - 1
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            if leaf and action == "write_file":
                exists = False
                break
            return Decision(False, "path_missing")
        if _is_link(info):
            return Decision(False, "link_denied")
        if not leaf or action == "list_directory":
            if not stat.S_ISDIR(info.st_mode):
                return Decision(False, "path_type_denied")
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return Decision(False, "path_type_denied")

    canonical = candidate.resolve(strict=exists)
    try:
        canonical_parts = canonical.relative_to(root).parts
    except ValueError:
        return Decision(False, "outside_workspace")
    if _sensitive(canonical_parts):
        return Decision(False, "sensitive_path")
    if not _permitted(rules, action, canonical_parts):
        return Decision(False, "not_allowed")
    return Decision(True, "allowed")


def evaluate(policy: dict, request: dict, workspace: Path) -> Decision:
    """Return whether a declared file operation is allowed for this workspace."""
    rules = _parse_policy(policy)
    if rules is None:
        return Decision(False, "invalid_policy")
    if type(request) is not dict or set(request) != {"action", "path"}:
        return Decision(False, "invalid_request")
    action = request["action"]
    if type(action) is not str or action not in _ACTIONS:
        return Decision(False, "action_denied")
    parts = _relative(request["path"], root=action == "list_directory")
    if parts is None:
        return Decision(False, "invalid_path")
    if _sensitive(parts):
        return Decision(False, "sensitive_path")
    if not _permitted(rules, action, parts):
        return Decision(False, "not_allowed")
    root = _workspace_root(workspace)
    if root is None:
        return Decision(False, "invalid_workspace")
    try:
        return _inspect(action, root, parts, rules)
    except (OSError, RuntimeError, ValueError):
        return Decision(False, "path_unavailable")


def prepare_read_snapshot(policy: dict, requests: object, workspace: Path) -> dict:
    """Prepare verified text replies for an isolated process before it starts."""
    if (type(requests) is not dict or set(requests) != {"version", "files"}
            or type(requests["version"]) is not int or requests["version"] != 1
            or type(requests["files"]) is not list or not 1 <= len(requests["files"]) <= _MAX_SHARED_FILES):
        raise ValueError("invalid file sharing requests")
    root = _workspace_root(workspace)
    if root is None:
        raise ValueError("workspace is unavailable")
    seen = set()
    files = []
    remaining = _MAX_SHARED_BYTES
    for item in requests["files"]:
        if type(item) is not dict or set(item) != {"route", "path", "sha256"}:
            raise ValueError("invalid file sharing request")
        route, path, digest = item["route"], item["path"], item["sha256"]
        if (type(route) is not str or _ROUTE_ID.fullmatch(route) is None or route in seen
                or type(digest) is not str or _SHA256.fullmatch(digest) is None):
            raise ValueError("invalid file sharing route or digest")
        if not evaluate(policy, {"action": "read_file", "path": path}, root).allowed:
            raise ValueError("file sharing request denied by policy")
        source = root.joinpath(*path.split("/"))
        info = source.lstat()
        if info.st_nlink != 1:
            raise ValueError("file sharing requires a single-link regular file")
        body = read_regular(source, min(remaining, _MAX_SHARED_FILE_BYTES), info)
        if sha256(body).hexdigest() != digest:
            raise ValueError("file sharing digest mismatch")
        if b"\x00" in body or next(secret_matches(body.decode("utf-8-sig")), None) is not None:
            raise ValueError("file sharing requires UTF-8 text without recognizable credentials")
        seen.add(route)
        remaining -= len(body)
        files.append({"route": route, "bodyBase64": b64encode(body).decode("ascii")})
    return {"version": 1, "files": files}
