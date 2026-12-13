"""Parse package-manager metadata gathered from an authenticated Linux system."""

from dataclasses import dataclass
from io import BytesIO
from pathlib import PurePosixPath
import re
import tarfile


OS_RELEASE_LIMIT = 16 * 1024
PACKAGE_DB_LIMIT = 8 * 1024 * 1024
PACKAGE_LIMIT = 8_000
OS_PATHS = ("/etc/os-release", "/usr/lib/os-release")
DISTRIBUTION_DATABASES = {"Debian", "Ubuntu", "Alpine"}
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+._-]{0,127}\Z", re.ASCII)
_VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~_-]{0,191}\Z", re.ASCII)
_SOURCE = re.compile(r"([a-z0-9+._-]+)(?: \(([^()]+)\))?\Z", re.ASCII)
_RELEASE_LINE = re.compile(r"(ID|VERSION_ID)=(?:\"([a-zA-Z0-9._-]+)\"|'([a-zA-Z0-9._-]+)'|([a-zA-Z0-9._-]+))\Z", re.ASCII)


class InventoryUnavailable(ValueError):
    """Fixed coverage reason for a selected SSH or Docker target."""


@dataclass(frozen=True)
class LinuxDistribution:
    ecosystem: str
    database: str


def distribution(blob):
    if not blob or len(blob) > OS_RELEASE_LIMIT:
        raise InventoryUnavailable("osv_linux_inventory")
    fields = {}
    for line in blob.decode("utf-8-sig").splitlines():
        if line.startswith(("ID=", "VERSION_ID=")):
            match = _RELEASE_LINE.fullmatch(line)
            if match is None or match[1] in fields:
                raise InventoryUnavailable("osv_linux_inventory")
            fields[match[1]] = next(value for value in match.groups()[1:] if value is not None)
    flavor, version = fields.get("ID"), fields.get("VERSION_ID", "")
    if flavor == "debian" and version in {"11", "12", "13"}:
        return LinuxDistribution(f"Debian:{version}", "/var/lib/dpkg/status")
    if flavor == "ubuntu" and version in {"22.04", "24.04", "26.04"}:
        return LinuxDistribution(f"Ubuntu:{version}:LTS", "/var/lib/dpkg/status")
    if flavor == "alpine" and re.fullmatch(r"3\.[0-9]{1,2}(?:\.[0-9]{1,2})?", version):
        release = ".".join(version.split(".")[:2])
        if release in {f"3.{minor}" for minor in range(20, 26)}:
            return LinuxDistribution(f"Alpine:v{release}", "/lib/apk/db/installed")
    raise InventoryUnavailable("osv_linux_unsupported")


def _fields(entry, separator, keys):
    result = {}
    for line in entry.splitlines():
        if line.startswith((" ", "\t")):
            continue
        name, mark, value = line.partition(separator)
        if mark and name in keys:
            if name in result:
                raise ValueError("duplicate package field")
            result[name] = value.strip()
    return result


def _dpkg(entry):
    fields = _fields(entry, ":", {"Package", "Status", "Source", "Version"})
    if not fields:
        return None
    status = fields["Status"].split()
    if len(status) != 3:
        raise ValueError("invalid dpkg status")
    if status[-1] in {"not-installed", "config-files"}:
        return None
    if status[1:] != ["ok", "installed"]:
        raise ValueError("unhealthy package status")
    name, version = fields["Package"], fields["Version"]
    if "Source" in fields:
        source = _SOURCE.fullmatch(fields["Source"])
        if source is None:
            raise ValueError("invalid source package")
        name, version = source[1], source[2] or version
    return name, version


def _apk(entry):
    fields = _fields(entry, ":", {"P", "V", "o"})
    if not fields:
        return None
    # Subpackages and their source package share the version in the apk database.
    return fields.get("o") or fields["P"], fields["V"]


def identities(blob, distro):
    if not blob or len(blob) > PACKAGE_DB_LIMIT:
        raise InventoryUnavailable("osv_linux_inventory")
    text = blob.decode("utf-8")
    fields = _apk if distro.ecosystem.startswith("Alpine:") else _dpkg
    packages = set()
    skipped = 0
    for entry in re.split(r"\r?\n\r?\n", text):
        try:
            item = fields(entry)
            if item is None:
                continue
            name, version = item
            if not _PACKAGE.fullmatch(name) or not _VERSION.fullmatch(version):
                raise ValueError("invalid installed package identity")
            if len(packages) >= PACKAGE_LIMIT:
                skipped += 1
                break
            packages.add((distro.ecosystem, name, version))
        except (KeyError, ValueError):
            skipped += 1
    if not packages:
        raise InventoryUnavailable("osv_linux_empty")
    return packages, skipped


def single_tar_file(blob, path, limit):
    """Read one regular file from Docker's tar stream without extracting any filesystem paths."""
    if len(blob) > limit + 64 * 1024:
        raise InventoryUnavailable("osv_linux_inventory")
    expected = PurePosixPath(path).name
    try:
        with tarfile.open(fileobj=BytesIO(blob), mode="r:") as archive:
            member = archive.next()
            if (member is None or member.name not in (expected, "./" + expected) or not member.isfile()
                    or member.issparse() or member.size > limit or archive.next() is not None):
                raise InventoryUnavailable("osv_linux_inventory")
            with archive.extractfile(member) as content:
                result = content.read(limit + 1)
            if len(result) != member.size:
                raise InventoryUnavailable("osv_linux_inventory")
            return result
    except (OSError, EOFError, tarfile.TarError):
        raise InventoryUnavailable("osv_linux_inventory") from None
