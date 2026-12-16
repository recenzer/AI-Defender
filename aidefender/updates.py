"""Discover stable desktop releases and stage verified updates."""
from dataclasses import dataclass
import ctypes
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import platform
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
from tempfile import mkdtemp, TemporaryDirectory
from time import monotonic
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile

from . import __version__
from .fileio import is_link

_REPO = "recenzer/AI-Defender"
_API = f"https://api.github.com/repos/{_REPO}/releases/latest"
_RELEASES = f"https://github.com/{_REPO}/releases"
_VERSION = r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}"
_DIGEST = r"sha256:[0-9a-f]{64}"
_MAX_ARCHIVE = 256 * 1024**2
_TIMEOUT = 10
_GITHUB_DOWNLOAD_HOSTS = {
    "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
}
_WINDOWS_SETUP = "windows-x64-Setup.exe"
_LINUX_APPIMAGE = "linux-x86_64.AppImage"
_APPIMAGE_READY = "AIDEFENDER_APPIMAGE_READY"
_APPIMAGE_STARTUP_TIMEOUT = 30
_NATIVE_FORMATS = {
    ("win32", "x86_64"): _WINDOWS_SETUP,
    ("linux", "x86_64"): _LINUX_APPIMAGE,
    ("darwin", "arm64"): "macos-arm64.dmg",
    ("darwin", "x86_64"): "macos-x86_64.dmg",
}
_FORMATS = {"win32": ("windows-x64.zip", ".exe"), "linux": ("linux-x86_64.tar.gz", "")}


class UpdateError(Exception):
    """Report a fixed failure reason to the desktop interface."""


@dataclass(frozen=True)
class Release:
    version: str
    filename: str = ""
    digest: str = ""
    size: int = 0
    notes: str = ""

    @property
    def native_installer(self) -> bool:
        return self.filename in {f"AI-Defender-{self.version}-{suffix}" for suffix in _NATIVE_FORMATS.values()}

    @property
    def page(self) -> str:
        return f"{_RELEASES}/tag/v{self.version}"

    @property
    def download_url(self) -> str:
        return f"{_RELEASES}/download/v{self.version}/{self.filename}"


class _Redirects(HTTPRedirectHandler):
    def __init__(self, hosts):
        self.hosts = hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != "https" or url.netloc not in self.hosts:
            raise UpdateError("redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url, hosts, accept):
    request = Request(url, headers={"Accept": accept, "User-Agent": f"AI-Defender/{__version__}"})
    return build_opener(_Redirects(hosts)).open(request, timeout=_TIMEOUT)


def _version_key(version):
    if not isinstance(version, str) or not re.fullmatch(_VERSION, version):
        raise UpdateError("version")
    return tuple(map(int, version.split(".")))


def _package_format():
    if platform.machine().lower() in {"amd64", "x86_64"}:
        return _FORMATS.get(sys.platform, ("", ""))
    return "", ""


def _native_format():
    arch = platform.machine().lower().replace("amd64", "x86_64")
    return _NATIVE_FORMATS.get((sys.platform, arch), "")


def latest_release(installed=__version__) -> Release | None:
    with _open(_API, {"api.github.com"}, "application/vnd.github+json") as response:
        payload = response.read(1024**2 + 1)
    if len(payload) > 1024**2:
        raise UpdateError("metadata")
    data = json.loads(payload)
    if not isinstance(data, dict) or data.get("draft") is not False or data.get("prerelease") is not False:
        raise UpdateError("metadata")
    tag = data.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("v"):
        raise UpdateError("version")
    version = tag[1:]
    if _version_key(version) <= _version_key(installed):
        return None

    notes = data.get("body")
    notes = notes.replace("\x00", "")[:6000] if isinstance(notes, str) else ""
    suffix, _ = _package_format()
    assets = data.get("assets", [])
    if not isinstance(assets, list):
        raise UpdateError("metadata")
    suffixes = (_native_format(), suffix)
    for candidate in filter(None, suffixes):
        filename = f"AI-Defender-{version}-{candidate}"
        matching = [asset for asset in assets if isinstance(asset, dict) and asset.get("name") == filename]
        if len(matching) != 1:
            continue
        asset, = matching
        size, digest = asset.get("size"), asset.get("digest")
        release = Release(version, filename, digest or "", size or 0, notes)
        if (type(size) is int and 0 < size <= _MAX_ARCHIVE and isinstance(digest, str)
                and re.fullmatch(_DIGEST, digest) and asset.get("state") == "uploaded"
                and asset.get("browser_download_url") == release.download_url):
            return release
    return Release(version, notes=notes)


def installation_root(executable: Path) -> Path:
    bundle = executable.parent
    if (bundle.name == "AI-Defender" and re.fullmatch(_VERSION, bundle.parent.name)
            and bundle.parent.parent.name == "updates"):
        return bundle.parent.parent.parent
    return bundle


def _download(release, path, report, check_cancelled):
    digest = hashlib.sha256()
    size = 0
    deadline = monotonic() + 180
    report("download", size, release.size)
    last_report = monotonic()
    try:
        with _open(release.download_url, _GITHUB_DOWNLOAD_HOSTS, "application/octet-stream") as response, path.open("xb") as out:
            while True:
                check_cancelled()
                chunk = response.read1(128 * 1024)
                check_cancelled()
                if not chunk:
                    break
                size += len(chunk)
                now = monotonic()
                if size > release.size or now > deadline:
                    raise UpdateError("download")
                digest.update(chunk)
                out.write(chunk)
                if now - last_report >= 0.1 or size == release.size:
                    report("download", size, release.size)
                    last_report = now
    except OSError:
        check_cancelled()
        raise
    report("verify", size, release.size)
    check_cancelled()
    if size != release.size or "sha256:" + digest.hexdigest() != release.digest:
        raise UpdateError("integrity")


def _archive_path(name, *, windows):
    parts = name.rstrip("/").split("/")
    if parts[0] != "AI-Defender" or any(part in {"", ".", ".."} or "\\" in part or ":" in part for part in parts):
        raise UpdateError("archive")
    if windows and any(part.rstrip(" .") != part or PureWindowsPath(part).is_reserved()
                       or re.search(r'[<>"|?*\x00-\x1f]', part) for part in parts):
        raise UpdateError("archive")
    return tuple(parts)


def _extract(path, stage, windows, check_cancelled):
    seen = set()
    expanded = 0

    def include(name, size):
        nonlocal expanded
        check_cancelled()
        parts = _archive_path(name, windows=windows)
        key = tuple(part.casefold() for part in parts) if windows else parts
        expanded += size
        if key in seen or len(seen) >= 20_000 or expanded > 1024**3:
            raise UpdateError("archive")
        seen.add(key)

    if windows:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                include(info.filename, info.file_size)
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise UpdateError("archive")
            for info in archive.infolist():
                check_cancelled()
                archive.extract(info, stage)
    else:
        with tarfile.open(path, "r:gz") as archive:
            members = []
            for member in archive:
                include(member.name, member.size)
                if not (member.isfile() or member.isdir() or member.issym()):
                    raise UpdateError("archive")
                if member.issym() and not member.name.startswith("AI-Defender/_internal/"):
                    raise UpdateError("archive")
                members.append(member)
            def filter_member(member, destination):
                check_cancelled()
                return tarfile.data_filter(member, destination)

            archive.extractall(stage, members=members, filter=filter_member)


def install_release(release: Release, executable: Path, *, installed=__version__, replace=False,
                    progress=None, cancelled=None) -> Path:
    def check_cancelled():
        if cancelled is not None and cancelled():
            raise UpdateError("cancelled")

    def report(phase, received=0, total=0):
        if progress is not None:
            progress(phase, received, total)

    check_cancelled()
    suffix, extension = _package_format()
    if release.native_installer:
        suffix = _native_format()
    if (_version_key(release.version) <= _version_key(installed) or not suffix
            or release.filename != f"AI-Defender-{release.version}-{suffix}"
            or not re.fullmatch(_DIGEST, release.digest) or not 0 < release.size <= _MAX_ARCHIVE):
        raise UpdateError("asset")
    if release.native_installer:
        # Keep the verified file available for the native installer.
        stage = Path(mkdtemp(prefix="aidefender-native-update-"))
        path = stage / release.filename
        try:
            _download(release, path, report, check_cancelled)
            check_cancelled()
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            raise
        return path
    root = installation_root(executable)
    updates = root / "updates"
    if not executable.is_absolute() or any(is_link(path.lstat()) for path in (executable, *executable.parents)):
        raise UpdateError("folder")
    updates.mkdir(exist_ok=True)
    if is_link(updates.lstat()):
        raise UpdateError("folder")
    target = updates / release.version
    if not replace and os.path.lexists(target):
        raise UpdateError("exists")
    with TemporaryDirectory(prefix=".download-", dir=updates) as temporary:
        stage = Path(temporary)
        path = stage / release.filename
        _download(release, path, report, check_cancelled)
        report("extract")
        _extract(path, stage, bool(extension), check_cancelled)
        bundle = stage / "AI-Defender"
        launcher_name = "AI-Defender" + extension
        for file in (launcher_name, "aidefender-cli" + extension, "_internal/aidefender/runtime/snapshot_cli.mjs"):
            if not stat.S_ISREG((bundle / file).lstat().st_mode):
                raise UpdateError("archive")
        if not extension and not os.access(bundle / launcher_name, os.X_OK):
            raise UpdateError("archive")
        check_cancelled()
        if replace:
            target = Path(mkdtemp(prefix=".replace-", dir=updates))
        else:
            try:
                target.mkdir()
            except FileExistsError:
                raise UpdateError("exists") from None
        try:
            bundle.rename(target / bundle.name)
        except OSError:
            target.rmdir()
            raise
    return target / bundle.name / launcher_name


def _appimage_target():
    running = os.environ.get("APPIMAGE")
    if running:
        target = Path(running).resolve(strict=True)
    else:
        configured = Path(os.environ.get("XDG_DATA_HOME", ""))
        data = configured if configured.is_absolute() else Path.home() / ".local" / "share"
        directory = data / "ai-defender"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        target = directory / "AI-Defender.AppImage"
    if os.path.lexists(target):
        if not stat.S_ISREG(target.lstat().st_mode):
            raise UpdateError("folder")
        with target.open("rb") as stream:
            header = stream.read(11)
        if not header.startswith(b"\x7fELF") or header[8:] != b"AI\x02":
            raise UpdateError("folder")
    return target


def launch_native(release: Release, installer: Path):
    suffix = _native_format()
    if not suffix or installer.name != release.filename or installer.name != f"AI-Defender-{release.version}-{suffix}":
        raise UpdateError("asset")
    if suffix == _WINDOWS_SETUP:
        launch_update(installer)
    elif suffix == _LINUX_APPIMAGE:
        process = _launch_appimage(installer)
        shutil.rmtree(installer.parent, ignore_errors=True)
        return process
    else:
        subprocess.run(["/usr/bin/open", str(installer)], check=True, timeout=_TIMEOUT)


def _appimage_ready_address(token: str) -> str:
    return "\0aidefender-ready-" + token


def report_appimage_ready() -> None:
    token = os.environ.pop(_APPIMAGE_READY, "")
    if not re.fullmatch(r"[a-f0-9]{32}", token):
        return
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
        try:
            sender.sendto(b"ready", _appimage_ready_address(token))
        except OSError:
            pass


def _wait_for_appimage(ready, process):
    deadline = monotonic() + _APPIMAGE_STARTUP_TIMEOUT
    while process.poll() is None and (remaining := deadline - monotonic()) > 0:
        ready.settimeout(min(remaining, 0.1))
        try:
            if ready.recv(16) == b"ready" and process.poll() is None:
                return
        except TimeoutError:
            continue
    raise UpdateError("startup")


def _launch_appimage(installer):
    from fcntl import flock, LOCK_EX, LOCK_NB

    target = _appimage_target()
    directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            flock(directory, LOCK_EX | LOCK_NB)
        except BlockingIOError:
            raise UpdateError("busy") from None
        return _replace_appimage(installer, target)
    finally:
        os.close(directory)


def _replace_appimage(installer, target):
    stage = Path(mkdtemp(prefix=".aidefender-update-", dir=target.parent))
    backup = stage / "previous.AppImage"
    keep_backup = False
    try:
        image = stage / "update.AppImage"
        shutil.copyfile(installer, image)
        image.chmod(0o700)
        token = secrets.token_hex(16)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as ready:
            ready.bind(_appimage_ready_address(token))
            if target.exists():
                os.link(target, backup)
            image.replace(target)
            process = None
            try:
                process = launch_update(target, appimage_ready=token)
                _wait_for_appimage(ready, process)
            except BaseException:
                try:
                    if process is not None:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.wait(timeout=5)
                        except (ProcessLookupError, subprocess.TimeoutExpired):
                            pass
                finally:
                    try:
                        if backup.exists():
                            backup.replace(target)
                        else:
                            target.unlink(missing_ok=True)
                    except OSError:
                        keep_backup = True
                        raise UpdateError(f"recovery:{stage}") from None
                raise
        return process
    finally:
        if not keep_backup:
            shutil.rmtree(stage, ignore_errors=True)


def launch_update(executable: Path, *args: str, appimage_ready: str | None = None) -> subprocess.Popen:
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
    if sys.platform == "linux":
        if Path(env.get("APPDIR", "")).name.startswith("appimage_extracted_"):
            env.setdefault("APPIMAGE_EXTRACT_AND_RUN", "1")
        for name in ("APPIMAGE", "APPDIR", "ARGV0", "OWD"):
            env.pop(name, None)
        original = env.pop("LD_LIBRARY_PATH_ORIG", None)
        if original is None:
            env.pop("LD_LIBRARY_PATH", None)
        else:
            env["LD_LIBRARY_PATH"] = original
    env.pop(_APPIMAGE_READY, None)
    if appimage_ready is not None:
        env[_APPIMAGE_READY] = appimage_ready
    return subprocess.Popen([str(executable), *args], cwd=executable.parent, env=env,
                            start_new_session=appimage_ready is not None)


def _wait_for_exit(pid):
    if pid <= 0 or pid == os.getpid():
        raise UpdateError("process")
    if os.name == "nt":
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        kernel.WaitForSingleObject.restype = wintypes.DWORD
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if handle is None:
            if ctypes.get_last_error() == 87:  # The process has already exited.
                return
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if kernel.WaitForSingleObject(handle, 25_000) != 0:
                raise UpdateError("process")
        finally:
            kernel.CloseHandle(handle)
    else:
        try:
            handle = os.pidfd_open(pid)
        except ProcessLookupError:
            return
        try:
            poll = select.poll()
            poll.register(handle, select.POLLIN)
            if not poll.poll(25_000):
                raise UpdateError("process")
        finally:
            os.close(handle)


def _replacement_stage(path, root):
    return (path.is_absolute() and path.parent == root / "updates"
            and re.fullmatch(r"\.replace-[a-z0-9_]{8}", path.name)
            and all(not is_link(parent.lstat()) for parent in (path, *path.parents)))


def launcher_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def replace_build(staged: Path, current: Path, notes: str, expected_digest: str) -> None:
    """Replace the portable core, retaining a recovery copy until its launcher starts."""
    bundle, target = staged.parent, current.parent
    if (not _replacement_stage(bundle.parent, installation_root(current))
            or current.name != staged.name or not target.is_dir()
            or any(is_link(path.lstat()) for path in (current, *current.parents))):
        raise UpdateError("folder")
    _, extension = _package_format()
    required = ("AI-Defender" + extension, "aidefender-cli" + extension, "_internal")
    names = (*required, "LICENSE", "NOTICE", "START-HERE.txt", "LICENSE-Python.txt", "LICENSE-Tk.txt",
             "LICENSE-Tcl.txt", "REVISION.txt")
    if not all((bundle / name).exists() and (target / name).exists() for name in required):
        raise UpdateError("folder")
    lock = bundle.parent.parent / ".replacement-lock"
    try:
        lock.mkdir()
    except FileExistsError:
        raise UpdateError("busy") from None
    preserve = False
    try:
        if launcher_digest(current) != expected_digest:
            raise UpdateError("changed")
        _replace_core(bundle, current, notes, names)
    except UpdateError as error:
        preserve = str(error).startswith("recovery:")
        raise
    finally:
        if not preserve:
            lock.rmdir()


def _replace_core(bundle, current, notes, names):
    target = current.parent
    work = Path(mkdtemp(prefix=".apply-", dir=bundle.parent))
    incoming, backup = work / "incoming", work / "backup"
    incoming.mkdir()
    backup.mkdir()
    backed_up, installed = [], []
    preserve = False
    try:
        for name in names:
            source = bundle / name
            if source.is_dir():
                shutil.copytree(source, incoming / name, symlinks=True)
            elif source.is_file():
                shutil.copy2(source, incoming / name)
        for name in names:
            if not (incoming / name).exists():
                continue
            existing = target / name
            if os.path.lexists(existing):
                if is_link(existing.lstat()):
                    raise UpdateError("folder")
                existing.rename(backup / name)
                backed_up.append(name)
        for name in names:
            if (incoming / name).exists():
                (incoming / name).rename(target / name)
                installed.append(name)
        launch_update(current, "--update-complete", str(os.getpid()), str(bundle.parent), notes[:6000])
    except Exception:
        try:
            for name in reversed(installed):
                (target / name).rename(incoming / name)
            for name in reversed(backed_up):
                (backup / name).rename(target / name)
        except OSError:
            preserve = True
            raise UpdateError("recovery:" + str(backup)) from None
        raise
    finally:
        if not preserve:
            shutil.rmtree(work, ignore_errors=True)


def finish_replacement(staged: Path, current: Path, parent_pid: int, expected_digest: str, notes: str) -> None:
    _wait_for_exit(parent_pid)
    replace_build(staged, current, notes, expected_digest)


def clean_replacement(current: Path, stage: Path, updater_pid: int) -> None:
    _wait_for_exit(updater_pid)
    if _replacement_stage(stage, installation_root(current)):
        shutil.rmtree(stage, ignore_errors=True)
