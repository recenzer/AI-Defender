"""Install the desktop's optional native analyzers before running a local scan."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp
from time import monotonic

from .analyzer_assets import analyzer_path, current_assets
from .analyzer_downloads import prepare_tools
from .fileio import is_link
from .image_archive import IMAGE_LIMIT, is_image_archive
from .image_audit import MAX_CANDIDATES, MAX_DATABASE_AGE, available_database as image_database, database_date
from .inventory import LOCK_LIMIT
from .linux_inventory import DISTRIBUTION_DATABASES
from .osv_databases import database
from .osv_scanner import _INPUTS, _database, available_database as osv_database
from .scan import MAX_BYTES, MAX_ENTRIES, SKIP
from .scan_control import checkpoint
from .tool_files import ToolError, managed_tools_dir, platform_tool, verified_tool
from .tool_runner import project_tool
from .workflow_audit import workflow_file
from .deployment import BUILD_FOLDERS


@dataclass(frozen=True)
class Selection:
    tools: tuple[str, ...] = ()
    ecosystems: tuple[str, ...] = ()


@dataclass(frozen=True)
class SetupPlan:
    tools: tuple[str, ...]
    ecosystems: tuple[str, ...]
    trivy_database: bool
    download_bytes: int
    installed_bytes: int
    database_bytes: int

    @property
    def actionable(self):
        return bool(self.tools or self.ecosystems or self.trivy_database)


def supported():
    return bool(getattr(sys, "frozen", False) and current_assets())


def enabled():
    return supported() and "AIDEFENDER_TOOLS_DIR" not in os.environ


def server_selection():
    # The remote distribution families are unknown until the SSH evidence is collected.
    return Selection(("osv",), tuple(sorted(DISTRIBUTION_DATABASES)))


def project_selection(root):
    root = Path(root)
    if is_link(root.lstat()) or not root.is_dir():
        return Selection()
    root = root.resolve()
    direct_build = root.name.casefold() in BUILD_FOLDERS
    tools = set()
    ecosystems = set()
    examined = 0
    archives = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        checkpoint()
        current = Path(current)
        examined += len(dirs) + len(files)
        if examined > MAX_ENTRIES:
            break
        for name in dirs[:]:
            if (name.casefold() in SKIP or (current == root and name.casefold() in BUILD_FOLDERS)
                    or not _ordinary(current / name, stat.S_ISDIR)):
                dirs.remove(name)
        dirs.sort()
        for name in sorted(files):
            checkpoint()
            path = current / name
            relative = path.relative_to(root).as_posix()
            kind = None if direct_build else project_tool(relative)
            ecosystem = None if direct_build else _INPUTS.get(name)
            image = path.suffix.casefold() == ".tar" and archives < MAX_CANDIDATES and "trivy" not in tools
            workflow = not direct_build and "zizmor" not in tools and workflow_file(relative)
            if not (kind or ecosystem or image or workflow):
                continue
            info = _ordinary(path, stat.S_ISREG)
            if info is None:
                continue
            if ecosystem and info.st_size <= LOCK_LIMIT:
                ecosystems.add(ecosystem)
            if kind and info.st_size <= MAX_BYTES:
                tools.add(kind)
            if workflow and info.st_size <= MAX_BYTES:
                tools.add("zizmor")
            if image:
                archives += 1
                try:
                    if info.st_size <= IMAGE_LIMIT and is_image_archive(path, info):
                        tools.add("trivy")
                except (OSError, ValueError):
                    pass
    if ecosystems:
        tools.add("osv")
    return Selection(tuple(sorted(tools)), tuple(sorted(ecosystems)))


def _ordinary(path, type_check):
    try:
        info = path.lstat()
        if not is_link(info) and type_check(info.st_mode):
            return info
    except OSError:
        pass
    return None


def plan(selection, *, refresh=False):
    assets = current_assets()
    now = datetime.now(timezone.utc)
    found = {}
    missing = []
    for key in selection.tools:
        checkpoint()
        try:
            platform_tool(key)
        except ToolError:
            continue
        if key in assets:
            try:
                found[key] = verified_tool(key)
            except ToolError:
                missing.append(key)

    ecosystems = []
    database_bytes = 0
    if ("osv" in found or "osv" in missing) and "AIDEFENDER_OSV_CACHE" not in os.environ:
        for ecosystem in selection.ecosystems:
            current = osv_database(ecosystem, now)
            if refresh or current is None or not current[2]:
                ecosystems.append(ecosystem)
                if current is not None:
                    archive = current[0] / "osv-scalibr" / ecosystem / "all.zip"
                    info = _ordinary(archive, stat.S_ISREG)
                    if info is not None:
                        database_bytes += info.st_size

    trivy = found.get("trivy")
    download_trivy_db = False
    if trivy is not None or "trivy" in missing:
        try:
            cache, date = image_database(trivy)
            download_trivy_db = refresh or now - date > timedelta(days=MAX_DATABASE_AGE)
            if download_trivy_db:
                info = _ordinary(cache / "db" / "trivy.db", stat.S_ISREG)
                if info is not None:
                    database_bytes += info.st_size
        except ToolError:
            download_trivy_db = True

    return SetupPlan(tuple(missing), tuple(ecosystems), download_trivy_db,
                     sum(assets[key].size for key in missing),
                     sum((assets[key].binary_size or 0) +
                         (assets[key].size if assets[key].binary_sha256 is None else 0)
                         for key in missing),
                     database_bytes)


def _trivy_database(trivy, cache, work):
    config = work / "trivy.yaml"
    config.write_text("{}\n", encoding="utf-8")
    env = {"HOME": str(work), "PATH": "/usr/bin:/bin", "TMPDIR": str(work)}
    if sys.platform == "win32":
        env.update({key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE") if key in os.environ})
        env.update(USERPROFILE=str(work), TEMP=str(work), TMP=str(work),
                   PATH=str(Path(os.environ.get("SYSTEMROOT", "C:/Windows")) / "System32"))
    for key in ("SSL_CERT_FILE", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
                "https_proxy", "http_proxy", "no_proxy"):
        if key in os.environ:
            env[key] = os.environ[key]
    command = [trivy, "--config", config, "--cache-dir", cache, "image", "--download-db-only",
               "--skip-version-check", "--disable-telemetry"]
    deadline = monotonic() + 600
    checkpoint()
    with subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as child:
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



def _safe_parents(path):
    for directory in (*reversed(path.parents), path):
        try:
            info = directory.lstat()
        except FileNotFoundError:
            directory.mkdir(mode=0o700, exist_ok=True)
            info = directory.lstat()
        if is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise ToolError("untrusted")


@contextmanager
def _setup_lock(target):
    _safe_parents(target.parent)
    lock = target.with_suffix(".lock")
    try:
        handle = lock.open("xb")
    except FileExistsError:
        info = _ordinary(lock, stat.S_ISREG)
        if info is None:
            raise ToolError("untrusted") from None
        handle = lock.open("r+b")
        if not os.path.samestat(info, os.fstat(handle.fileno())):
            handle.close()
            raise ToolError("untrusted")
    with handle:
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ToolError("setup_busy") from None
        yield


def _publication_component(target, relative):
    for parent in reversed(relative.parents):
        if not parent.parts:
            continue
        try:
            info = (target / parent).lstat()
        except FileNotFoundError:
            break
        if is_link(info):
            raise ToolError("untrusted")
        if stat.S_ISREG(info.st_mode):
            # Replace a damaged managed directory with its complete staged subtree.
            return parent
        if not stat.S_ISDIR(info.st_mode):
            raise ToolError("untrusted")
    return relative


def _publish(source, target, components):
    # Downloads and validation finish before changing any installed component.
    _safe_parents(target)
    components = tuple(dict.fromkeys(_publication_component(target, relative) for relative in components))
    for relative in components:
        _safe_parents((target / relative).parent)
    # A failed rollback must survive automatic cleanup of the download staging area.
    backup = Path(mkdtemp(prefix=".recovery-", dir=target.parent))
    rollback_incomplete = False
    replaced = []
    try:
        for relative in components:
            dest = target / relative
            previous = backup / relative
            previous.parent.mkdir(parents=True, exist_ok=True)
            try:
                dest.rename(previous)
            except FileNotFoundError:
                previous = None
            replaced.append((dest, previous, False))
            (source / relative).rename(dest)
            replaced[-1] = dest, previous, True
    except OSError:
        for dest, previous, published in reversed(replaced):
            try:
                if published:
                    dest.rename(source / dest.relative_to(target))
                if previous is not None:
                    previous.rename(dest)
            except OSError:
                rollback_incomplete = True
        if rollback_incomplete:
            logging.getLogger(__name__).error(
                "Analyzer setup rollback was incomplete. Remaining original files are in %s "
                "next to the managed tools directory.", backup.name,
            )
            raise ToolError("setup_rollback_failed") from None
        raise
    finally:
        if not rollback_incomplete:
            shutil.rmtree(backup)


def install(setup, progress):
    if not setup.actionable:
        return
    target = managed_tools_dir()
    assets = current_assets()
    with _setup_lock(target), TemporaryDirectory(prefix=".download-", dir=target.parent) as temp:
        work = Path(temp)
        tools = work / "tools"
        selected = {key: assets[key] for key in setup.tools}
        if selected:
            prepare_tools(sys.platform, selected, tools, progress=progress)
        else:
            tools.mkdir()
        components = [analyzer_path(tools, key, sys.platform).relative_to(tools) for key in selected]
        components.extend(path.relative_to(tools) for path in tools.glob(".*-assets/*"))
        for ecosystem in setup.ecosystems:
            checkpoint()
            progress(f"OSV · {ecosystem}")
            output = tools / "osv"
            database(None, output, ecosystem)
            cache = output / "cache"
            date, _ = _database(cache, ecosystem, datetime.now(timezone.utc))
            if date == "unknown":
                raise ToolError("osv_database")
            components.append((cache / "osv-scalibr" / ecosystem).relative_to(tools))
        if setup.trivy_database:
            progress("Trivy · база образов")
            executable = analyzer_path(tools, "trivy", sys.platform) if "trivy" in selected else verified_tool("trivy")
            cache = tools / "trivy" / "cache"
            _trivy_database(executable, cache, work)
            components.append((cache / "db").relative_to(tools))
        checkpoint()
        _publish(tools, target, components)
