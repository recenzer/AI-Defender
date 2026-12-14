"""Prepare hash-pinned desktop analyzers in a new directory."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen

from .analyzer_assets import analyzer_path
from .analyzer_archive import archive_binary
from .scan_control import checkpoint


def copy_checked(source, dest, size, digest):
    check = sha256()
    remaining = size
    with dest.open("xb") as target:
        while remaining:
            checkpoint()
            block = source.read(min(remaining, 1024 * 1024))
            if not block:
                raise ValueError(f"{dest.name}: unexpected end of file")
            target.write(block)
            check.update(block)
            remaining -= len(block)
        if source.read(1) or (digest and check.hexdigest() != digest):
            raise ValueError(f"{dest.name}: checksum or size mismatch")


def prepare_tools(system, assets, output, source=None, *, progress=None):
    if output.exists():
        raise ValueError("Choose a new output directory.")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="ad-analyzers-", dir=output.parent) as temp:
        work = Path(temp)
        result = work / "tools"
        result.mkdir()
        for key, asset in assets.items():
            checkpoint()
            if progress is not None:
                progress(key)
            filename = asset.url.rsplit("/", 1)[1]
            archive = work / filename
            dest = analyzer_path(result, key, system)
            dest.parent.mkdir(exist_ok=True)
            if source is not None:
                stream = (source / filename).open("rb")
            else:
                request = Request(asset.url, headers={"User-Agent": "AI-Defender-local-build"})
                stream = urlopen(request, timeout=20)
            with stream:
                if source is None and not stream.geturl().startswith("https://"):
                    raise ValueError("Expected HTTPS.")
                copy_checked(stream, archive, asset.size, asset.sha256)
            if asset.member:
                with archive_binary(archive, asset) as (binary, size):
                    if asset.binary_size is not None and asset.binary_size != size:
                        raise ValueError(f"{filename}: unexpected binary size")
                    copy_checked(binary, dest, size, asset.binary_sha256)
                if asset.binary_sha256 is None:
                    upstream = result / (".macos-assets" if system == "darwin" else ".analyzer-assets")
                    upstream.mkdir(exist_ok=True)
                    archive.rename(upstream / filename)
            else:
                archive.rename(dest)
            if system != "win32":
                dest.chmod(0o755)
        if output.exists():
            raise ValueError("Choose a new output directory.")
        result.rename(output)
