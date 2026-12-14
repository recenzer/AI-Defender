"""Install the desktop's optional macOS analyzers before running a local scan."""
import errno
import os
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

from .fileio import is_link
from .image_audit import database_date
from .macos_tool_setup import prepare
from .macos_tools import MAC_NAMES
from .osv_databases import ECOSYSTEMS, database
from .scan_control import checkpoint
from .tool_files import ToolError, macos_managed_tools_dir, tools_dir


def _complete(directory):
    binaries = (directory / name if key in {"ruff", "hadolint"} else directory / key / name
                for key, name in MAC_NAMES.items())
    cache = directory / "osv" / "cache" / "osv-scalibr"
    return (all(path.is_file() for path in binaries)
            and all((cache / key / filename).is_file()
                    for key in ECOSYSTEMS for filename in ("all.zip", "all.json"))
            and all((directory / "trivy" / "cache" / "db" / filename).is_file()
                    for filename in ("trivy.db", "metadata.json")))


def should_offer():
    if (sys.platform != "darwin" or not getattr(sys, "frozen", False)
            or "AIDEFENDER_TOOLS_DIR" in os.environ or platform.machine() not in {"arm64", "x86_64"}):
        return False
    return not _complete(tools_dir())


def _trivy_database(trivy, work):
    config = work / "trivy.yaml"
    config.write_text("{}\n", encoding="utf-8")
    cache = trivy.parent / "cache"
    env = {"HOME": str(work), "PATH": "/usr/bin:/bin", "TMPDIR": str(work)}
    for key in ("SSL_CERT_FILE", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
                "https_proxy", "http_proxy", "no_proxy"):
        if key in os.environ:
            env[key] = os.environ[key]
    command = [trivy, "--config", config, "--cache-dir", cache, "image", "--download-db-only",
               "--skip-version-check", "--disable-telemetry"]
    deadline = monotonic() + 600
    checkpoint()
    with subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            while child.poll() is None:
                checkpoint()
                if monotonic() >= deadline:
                    raise ToolError("timeout")
                try:
                    child.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    if child.returncode:
        raise ToolError("trivy_database")
    database_date(cache)


def install(progress):
    target = macos_managed_tools_dir()
    for directory in reversed(target.parents):
        try:
            if is_link(directory.lstat()) or not directory.is_dir():
                raise ToolError("untrusted")
        except FileNotFoundError:
            directory.mkdir(mode=0o700, exist_ok=True)
    if target.is_symlink():
        raise ToolError("untrusted")
    if target.exists() and _complete(target):
        return
    with TemporaryDirectory(prefix=".download-", dir=target.parent) as temp:
        work = Path(temp)
        tools = work / "tools"
        prepare(platform.machine(), MAC_NAMES, tools, progress=progress)
        for ecosystem in ECOSYSTEMS:
            checkpoint()
            progress(f"OSV · {ecosystem}")
            database(None, tools / "osv", ecosystem)
        progress("Trivy · база образов")
        _trivy_database(tools / "trivy" / MAC_NAMES["trivy"], work)
        checkpoint()
        if not _complete(tools):
            raise ToolError("incomplete")
        try:
            tools.rename(target)
        except OSError as error:
            if error.errno not in {errno.EEXIST, errno.ENOTEMPTY} or not _complete(target):
                raise
