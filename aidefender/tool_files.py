"""Locate only the reviewed optional tool versions outside the directory being scanned."""

from dataclasses import dataclass, replace
import hashlib
import os
import platform
from pathlib import Path
import stat
import sys
import tarfile
import zipfile

from .analyzer_assets import analyzer_path, current_assets
from .fileio import is_link
from .scan_control import checkpoint, current_cancel
from .updates import installation_root


@dataclass(frozen=True)
class ToolFile:
    title: str
    version: str
    filename: str
    size: int
    sha256: str


TOOLS = {
    "ruff": ToolFile("Ruff", "0.17.7", "ruff.exe", 27_393_328,
                     "10a72f4f2d9aea997866bbfa6e1f64301a408caccd1e1b8692b6cecd14995660"),
    "hadolint": ToolFile("Hadolint", "2.16.1", "hadolint.exe", 87_470_592,
                         "5a6143afe4def7cab2d0f7deb1038171ee16095c2a020df648fdb75d541301da"),
    "csp": ToolFile("Google CSP Evaluator", "1.1.8", "csp_evaluator-1.1.8.tgz", 79_066,
                    "2b4f2a30ed67a39908708c05ba559accbad0b5a6c0fa29f1761a641a342fd904"),
}


# The Windows site bundle is independent of the optional project analyzers.
SITE_FILES = {
    "node": ToolFile("Node.js", "24.19.0", "node.exe", 92_825_416,
                     "3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237"),
    "headerfacts": ToolFile("Nuclei matchers", "3.11.1", "aidefender-header-facts.exe", 33_317_888,
                            "fbfce9086852e400a6c2e86911044a4cfd1cd6a9d8198b1cbd9023dcef4f8d69"),
    "mdn": ToolFile("MDN HTTP Observatory", "1.7.2", "mdn-http-observatory-1.7.2.tgz", 242_899,
                    "538d00277f2a6a807d7bf9b22424702b669ddbd47ce6adc92a9b6ea236c73867"),
    "structured": ToolFile("Structured Headers", "2.1.1", "structured-headers-2.1.1.tgz", 29_985,
                           "7504e86640124ce4147b562cdeabba2d407317041679327112e6b0d081eb704d"),
}


NATIVE_SITE_NODE = {
    ("darwin", "arm64"): (121_306_800, "27db838bb204ef7c21df2931f5656e4c8fb32e6e947f363a402b49714d32b5b1"),
    ("darwin", "x86_64"): (123_666_640, "1052eb9c7d6c60a79b968e09f75af55a73462b0f6dff0964336d63b5e13eb63c"),
    ("linux", "x86_64"): (125_989_464, "bc17c508ffeed0ec622934f9b7fa72f8e78da65350e63c3eceb56fa688aa5e12"),
}


OSV_FILE = ToolFile("OSV-Scanner", "2.7.1", "osv-scanner.exe", 59_462_656,
                    "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800")
LOCAL_FILES = {
    "zizmor": ToolFile("zizmor", "1.33.1", "zizmor.exe", 37_292_544,
                       "05216eb5936cd97e336b058af82459abf7696114f931960a189a8a9b4afa500e"),
    "trivy": ToolFile("Trivy", "0.77.0", "trivy.exe", 180_930_048,
                      "74620b113b62939febd6c6665a211edec41ad9692d5685ec19c474eef3c161a6"),
}


class ToolError(Exception):
    """Report only fixed cause identifiers. Paths and tool output may contain secrets."""


def managed_tools_dir() -> Path:
    assets = current_assets()
    if not assets:
        raise ToolError("platform")
    pins = "".join(asset.sha256 for asset in assets.values())
    edition = hashlib.sha256(pins.encode("ascii")).hexdigest()[:12]
    if sys.platform == "darwin":
        data = Path.home() / "Library" / "Application Support"
        application = "AI-Defender"
    elif sys.platform == "win32":
        configured = Path(os.environ.get("LOCALAPPDATA", ""))
        data = configured if configured.is_absolute() else Path.home() / "AppData" / "Local"
        application = "AI-Defender"
    else:
        configured = Path(os.environ.get("XDG_DATA_HOME", ""))
        data = configured if configured.is_absolute() else Path.home() / ".local" / "share"
        application = "ai-defender"
    return data / application / f"managed-tools-{edition}"


def bundled_tools_dir() -> Path:
    if "AIDEFENDER_TOOLS_DIR" in os.environ:
        return Path(os.environ["AIDEFENDER_TOOLS_DIR"])
    if getattr(sys, "frozen", False):
        executable = Path(sys.executable)
        if sys.platform == "darwin" and executable.parent.name == "MacOS" and executable.parents[2].suffix == ".app":
            adjacent = executable.parents[3] / "tools"
            fallback = Path.home() / "Library" / "Application Support" / "AI-Defender" / "tools"
            return adjacent if adjacent.is_dir() else fallback
        return installation_root(executable) / "tools"
    return Path(__file__).resolve().parents[1] / "build" / "tools"


def tools_dir() -> Path:
    if "AIDEFENDER_TOOLS_DIR" not in os.environ and getattr(sys, "frozen", False) and current_assets():
        managed = managed_tools_dir()
        if managed.is_dir():
            return managed
    return bundled_tools_dir()


def analyzer_roots(primary=None):
    primary = tools_dir() if primary is None else primary
    if "AIDEFENDER_TOOLS_DIR" in os.environ or not getattr(sys, "frozen", False):
        return (primary,)
    return tuple(dict.fromkeys((primary, bundled_tools_dir())))


def platform_tool(key: str) -> ToolFile:
    tool = {**TOOLS, **SITE_FILES, **LOCAL_FILES, "osv": OSV_FILE}[key]
    if key == "node":
        native = NATIVE_SITE_NODE.get((sys.platform, platform.machine().lower()))
        if native is not None:
            return replace(tool, filename="node", size=native[0], sha256=native[1])
    asset = current_assets().get(key)
    if asset is not None:
        if sys.platform == "darwin":
            macos_major = platform.mac_ver()[0].partition(".")[0]
            minimum = 13 if key == "osv" else 15 if key == "hadolint" else 0
            if macos_major.isdecimal() and int(macos_major) < minimum:
                raise ToolError("platform")
        filename = analyzer_path(Path(), key, sys.platform).name
        return replace(tool, filename=filename, size=asset.binary_size or 0, sha256=asset.binary_sha256 or "")
    if tool.filename.endswith(".exe") and sys.platform != "win32":
        raise ToolError("platform")
    return tool


def verified_tool(key: str) -> Path:
    tool = platform_tool(key)
    if key == "node" and sys.platform == "darwin" and getattr(sys, "frozen", False):
        executable = Path(sys.executable)
        contents = executable.parents[1]
        if executable.parent.name == "MacOS" and contents.name == "Contents":
            embedded = contents / "Resources" / "site" / tool.filename
            if embedded.parent.is_dir():
                return _verified_path(embedded, key, tool)
    roots = (bundled_tools_dir(),) if key in SITE_FILES else analyzer_roots()
    failure = None
    for root in roots:
        base = root
        if key == "osv" or key in LOCAL_FILES:
            base /= key
        elif key in SITE_FILES:
            base /= "site"
        try:
            if not base.is_absolute() or ".." in base.parts or base.drive.startswith(("\\\\", "//")):
                raise ToolError("untrusted")
            return _verified_path(base / tool.filename, key, tool)
        except ToolError as error:
            if failure is None or str(failure) == "missing":
                failure = error
    raise failure


def verified_system_site_node() -> Path:
    """Use the pinned Windows Node binary from the standard installer location."""
    program_files = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles")
    if sys.platform != "win32" or not program_files:
        raise ToolError("missing")
    root = Path(program_files)
    if not root.is_absolute() or ".." in root.parts or root.drive.startswith(("\\\\", "//")):
        raise ToolError("untrusted")
    tool = SITE_FILES["node"]
    return _verified_path(root / "nodejs" / tool.filename, "node", tool)


def _verified_path(path: Path, key: str, tool: ToolFile) -> Path:
    try:
        # Never search the input tree or PATH for third-party analyzers.
        if any(is_link(parent.lstat()) for parent in path.parents):
            raise ToolError("untrusted")
        info = path.lstat()
        size, expected_digest = tool.size, tool.sha256
        if not size:
            from .analyzer_archive import archive_binary

            asset = current_assets()[key]
            directory = ".macos-assets" if sys.platform == "darwin" else ".analyzer-assets"
            base = path.parent.parent if key == "osv" or key in LOCAL_FILES else path.parent
            archive = base / directory / asset.url.rsplit("/", 1)[1]
            if any(is_link(parent.lstat()) for parent in archive.parents):
                raise ToolError("untrusted")
            with archive_binary(archive, asset) as (source, size):
                expected_digest = _digest(source)
        if (is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_size != size
                or (sys.platform != "win32" and (key == "node" or key in current_assets())
                    and not os.access(path, os.X_OK))):
            raise ToolError("untrusted")
        with path.open("rb") as stream:
            if not os.path.samestat(info, os.fstat(stream.fileno())):
                raise ToolError("untrusted")
            digest = _digest(stream)
        if digest != expected_digest or not os.path.samestat(info, path.lstat()):
            raise ToolError("untrusted")
    except FileNotFoundError:
        raise ToolError("missing") from None
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile):
        raise ToolError("untrusted") from None
    return path


def _digest(stream):
    if current_cancel.get() is None:
        return hashlib.file_digest(stream, "sha256").hexdigest()
    result = hashlib.sha256()
    while block := stream.read(1024 * 1024):
        checkpoint()
        result.update(block)
    return result.hexdigest()


def local_analyzers_prepared():
    if getattr(sys, "frozen", False) and (installation_root(Path(sys.executable)) / "LOCAL-ANALYZERS-PREVIEW.txt").is_file():
        return True
    return any((tools_dir() / name).is_dir() for name in LOCAL_FILES)


def tool_inventory(*, site=False):
    inventory = []
    files = {**SITE_FILES, "csp": TOOLS["csp"]} if site else TOOLS
    for key, tool in files.items():
        state = "verified"
        try:
            verified_tool(key)
        except ToolError as error:
            state = str(error)
        inventory.append({"id": key, "name": tool.title, "version": tool.version, "status": state})
    return inventory
