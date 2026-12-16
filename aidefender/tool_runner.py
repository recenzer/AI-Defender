"""Run a fixed set of local linters on bounded, anonymous copies of already-read files."""

from contextlib import nullcontext
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic

from .process_memory import resident_memory
from .scan_control import checkpoint, current_cancel, ScanCancelled

from .tool_files import ToolError, verified_tool
from .tool_rules import ToolRun, make_finding, rule_ids


MAX_OUTPUT = 4 * 1024 * 1024
MAX_BYTES = 32 * 1024 * 1024
MAX_INPUTS = {"ruff": 2048, "hadolint": 512}


def _unique(items):
    values = {}
    for key, value in items:
        if key in values:
            raise ValueError("Duplicate key")
        values[key] = value
    return values


def run_json(args, directory, *, allowed=(0,), timeout=15, input_stream=None,
             object_output=False, return_status=False, max_output=None, env_extra=None, max_rss=None):
    """Bound time and output, avoid shell expansion and ignore user/project tool settings."""
    env = {key: value for key, value in os.environ.items()
           if key.upper() in {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TMP", "TEMP"}}
    env.update(env_extra or {})
    max_output = MAX_OUTPUT if max_output is None else max_output
    output = bytearray()

    def drain():
        try:
            while len(output) <= max_output:
                chunk = child.stdout.read(min(32768, max_output + 1 - len(output)))
                if not chunk:
                    return
                output.extend(chunk)
            child.kill()
        except OSError:
            return

    checkpoint()
    source = subprocess.DEVNULL if input_stream is None else input_stream
    with subprocess.Popen(args, shell=False, stdin=source, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, cwd=directory, env=env, bufsize=0,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as child:
        reader = Thread(target=drain, daemon=True)
        reader.start()
        try:
            if current_cancel.get() is None and max_rss is None:
                child.wait(timeout=timeout)
            else:
                deadline = monotonic() + timeout
                with resident_memory(child.pid) if max_rss else nullcontext() as read_memory:
                    while True:
                        checkpoint()
                        if max_rss and read_memory() > max_rss:
                            raise ToolError("memory_limit")
                        left = deadline - monotonic()
                        if left <= 0:
                            raise subprocess.TimeoutExpired(args, timeout)
                        try:
                            child.wait(timeout=min(0.1, left))
                            checkpoint()
                            break
                        except subprocess.TimeoutExpired:
                            continue
        except (ScanCancelled, ToolError, subprocess.TimeoutExpired) as error:
            child.kill()
            child.wait()
            reader.join(1)
            if isinstance(error, subprocess.TimeoutExpired):
                raise ToolError("timeout") from None
            raise
        reader.join(1)
        if reader.is_alive() or len(output) > max_output:
            raise ToolError("output_limit")
        if child.returncode not in allowed:
            raise ToolError("failed")
    try:
        data = json.loads(output.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise ToolError("bad_output") from None
    if object_output:
        if not isinstance(data, dict):
            raise ToolError("bad_output")
    elif not isinstance(data, list) or len(data) > 10_000:
        raise ToolError("bad_output")
    return (data, child.returncode) if return_status else data


def _invoke(key, executable, directory, files):
    if key == "ruff":
        enabled = ",".join(code.removeprefix("RUFF-") for code in rule_ids("RUFF-"))
        return run_json([executable, "check", "--isolated", "--no-cache", "--no-fix", "--ignore-noqa",
                         "--no-respect-gitignore", "--select", enabled, "--output-format", "json", "."],
                        directory, allowed=(0, 1))
    (directory / "policy.yaml").write_bytes(b"{}\n")
    return run_json([executable, "--no-fail", "--disable-ignore-pragma", "-c", "policy.yaml",
                     "-f", "json", *files], directory)


def _parse(key, records, files, directory):
    findings = []
    bad_inputs = set()
    for item in records:
        if not isinstance(item, dict):
            raise ToolError("bad_output")
        code = item.get("code")
        if key == "ruff":
            location = item.get("location")
            if not isinstance(location, dict):
                raise ToolError("bad_output")
            line = location.get("row")
            path = item.get("filename")
            if not isinstance(path, str) or Path(path).parent != directory:
                raise ToolError("bad_output")
            name = Path(path).name
        else:
            line, name = item.get("line"), item.get("file")
        if (not isinstance(name, str) or name not in files or type(line) is not int
                or not 1 <= line <= 1_048_577 or not isinstance(code, str)):
            raise ToolError("bad_output")
        if code in {"invalid-syntax", "syntax-error", "DL1000"}:
            bad_inputs.add(name)
            continue
        rule = key.upper() + "-" + code
        if rule in rule_ids(key.upper() + "-"):
            findings.append(make_finding(rule, files[name], line))
        elif key == "ruff" or not re.fullmatch(r"(?:DL|SC)[0-9]{4}", code, re.ASCII):
            raise ToolError("bad_output")
    return list(dict.fromkeys(findings)), len(bad_inputs)


def _analyze(key, inputs):
    executable = verified_tool(key)
    suffix = "py" if key == "ruff" else "Dockerfile"
    with TemporaryDirectory(prefix="ad-lint-") as temp:
        directory = Path(temp).resolve()
        files = {}
        for index, (relative, data) in enumerate(inputs):
            name = f"unit{index}.{suffix}"
            files[name] = relative
            (directory / name).write_bytes(data)
        records = _invoke(key, executable, directory, files)
        return _parse(key, records, files, directory)


def project_tool(relative):
    filename = PurePosixPath(relative).name.lower()
    if filename.endswith((".py", ".pyw")):
        return "ruff"
    if filename == "dockerfile" or filename.startswith("dockerfile.") or filename.endswith(".dockerfile"):
        return "hadolint"


class ProjectTools:
    def __init__(self):
        self.items = {key: [] for key in MAX_INPUTS}
        self.over_limit = set()
        self.copied = 0

    def add(self, relative, data):
        key = project_tool(relative)
        if key is None:
            return
        if len(self.items[key]) >= MAX_INPUTS[key] or self.copied + len(data) > MAX_BYTES:
            self.over_limit.add(key)
            return
        self.copied += len(data)
        self.items[key].append((relative, data))

    def analyze(self, built_in, progress):
        # A specific credential signature beats a second generic password diagnostic.
        secrets = {(item.path, item.line) for item in built_in
                   if item.rule.startswith("secret.") or "LITERAL_SECRET" in item.rule}
        for key, inputs in self.items.items():
            limited = key in self.over_limit
            if not inputs:
                yield ToolRun(key, "incomplete" if limited else "skipped", 0,
                              reason="input_limit" if limited else "no_files"), []
                continue
            if progress:
                progress(key, len(inputs))
            try:
                found, failed = _analyze(key, inputs)
            except ToolError as error:
                yield ToolRun(key, "incomplete", 0, reason=str(error)), []
                continue
            except (OSError, ValueError, RecursionError):
                yield ToolRun(key, "incomplete", 0, reason="failed"), []
                continue
            new = [item for item in found if not (
                item.rule in {"RUFF-S105", "RUFF-S106", "RUFF-S107"} and (item.path, item.line) in secrets)]
            reason = "input_limit" if limited else "syntax" if failed else ""
            yield ToolRun(key, "incomplete" if reason else "completed", len(inputs) - failed, len(new), reason), new
