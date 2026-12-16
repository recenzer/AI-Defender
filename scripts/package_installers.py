"""Package an already verified desktop build as one native download."""
import argparse
from hashlib import file_digest
import json
import os
import re
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import zipfile

from build_release import ROOT, git

sys.path.insert(0, str(ROOT))
from aidefender import __version__
from aidefender.app_icon import shield_png, windows_icon
from aidefender.tool_files import SITE_FILES


NODE_DIST = "https://nodejs.org/dist/v" + SITE_FILES["node"].version
NODE_ARCHIVES = {
    ("darwin", "arm64"): ("darwin-arm64", "8294b7aa9b03997481c06babf1e8b270c859358f27da57a11509afe537ac381d"),
    ("darwin", "x86_64"): ("darwin-x64", "d1b5e999db158c62fe8f7267a4476b035d8bd93b1a605bac24a3f0dd166e3316"),
    ("linux", "x86_64"): ("linux-x64", "f625d97cd707df4ff96254916fbc5ff014f09c09effe5a1e0ca8f6d41a8789d4"),
}
NODE_WINDOWS_ZIP = "57f71ab3652e797d84acddc79c81cc9ff1c6ddb2a1974cdb83f00fee9bff4c73"
NODE_LICENSE = "d9c4eeda951d6d08f4aa1316b61aafcf67e6da5f79b18f8edeb56fa6abdc038c"
APPIMAGE_TOOL = "https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage"
APPIMAGE_TOOL_SHA = "ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0"
APPIMAGE_RUNTIME = "https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-x86_64"
APPIMAGE_RUNTIME_SHA = "617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46"


def call(*args, **kwargs):
    return subprocess.run([str(x) for x in args], check=True, **kwargs)


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def download(url, output, expected, limit=128 * 1024**2):
    if not output.is_file():
        call("curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
             "--proto-redir", "=https", "--retry", "2", "--max-time", "180", "--max-filesize", limit,
             "--output", output, url)
    if output.stat().st_size > limit or digest(output) != expected:
        raise ValueError(f"Download hash or size mismatch for {output.name}")


def node_runtime(work, dest):
    """Include just the official runtime and its license, without npm or install scripts."""
    dest.mkdir(parents=True)
    spec = SITE_FILES["node"]
    if sys.platform == "win32":
        prefix = f"node-v{spec.version}-win-x64"
        package = work / (prefix + ".zip")
        download(f"{NODE_DIST}/{package.name}", package, NODE_WINDOWS_ZIP)
        with zipfile.ZipFile(package) as archive:
            for source, output, limit in (("node.exe", "node.exe", spec.size),
                                          ("LICENSE", "LICENSE-Node.txt", 256 * 1024)):
                entry = archive.getinfo(f"{prefix}/{source}")
                if not 1 <= entry.file_size <= limit:
                    raise ValueError(f"Invalid Node.js ZIP member: {source}")
                with archive.open(entry) as stream, (dest / output).open("xb") as target:
                    shutil.copyfileobj(stream, target)
        if digest(dest / "node.exe") != spec.sha256 or digest(dest / "LICENSE-Node.txt") != NODE_LICENSE:
            raise ValueError("Invalid Node.js executable or license digest")
        return
    target, expected = NODE_ARCHIVES[sys.platform, platform.machine()]
    base = f"node-v{spec.version}-{target}"
    package = work / (base + ".tar.gz")
    download(f"{NODE_DIST}/{package.name}", package, expected)
    with tarfile.open(package, "r:gz") as archive:
        for member, output, limit in (("bin/node", "node", 160 * 1024**2), ("LICENSE", "LICENSE-Node.txt", 256 * 1024)):
            entry = archive.getmember(f"{base}/{member}")
            if not entry.isfile() or not 1 <= entry.size <= limit:
                raise ValueError("Invalid Node.js archive member")
            with archive.extractfile(entry) as source, (dest / output).open("xb") as target_file:
                shutil.copyfileobj(source, target_file)
    (dest / "node").chmod(0o755)


def sign_windows(*paths):
    thumbprint = os.environ.get("AIDEFENDER_WINDOWS_CERT_THUMBPRINT")
    if thumbprint is None:
        return
    if not re.fullmatch(r"[a-fA-F0-9]{40}", thumbprint):
        raise ValueError("Provide the Authenticode certificate thumbprint as 40 hexadecimal digits")
    signtool = os.environ.get("AIDEFENDER_SIGNTOOL") or shutil.which("signtool")
    if not signtool:
        raise ValueError("Windows SDK SignTool was not found")
    timestamp = os.environ.get("AIDEFENDER_WINDOWS_TIMESTAMP_URL", "http://timestamp.digicert.com")
    call(signtool, "sign", "/sha1", thumbprint, "/fd", "SHA256", "/tr", timestamp, "/td", "SHA256", *paths)
    for path in paths:
        call(signtool, "verify", "/pa", "/tw", path)


def mac_signing():
    identity = os.environ.get("AIDEFENDER_MAC_SIGN_IDENTITY")
    profile = os.environ.get("AIDEFENDER_MAC_NOTARY_PROFILE")
    if (identity or profile) and (not identity or not identity.startswith("Developer ID Application: ") or not profile):
        raise ValueError("A notarized installer requires a Developer ID Application identity and a notary profile")
    return identity, profile


def windows(work, artifact_dir, output):
    zip_path = artifact_dir / f"AI-Defender-{__version__}-windows-x64.zip"
    checksum = next(line.split("  ", 1)[0] for line in
                    (artifact_dir / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines()
                    if line.endswith("  " + zip_path.name))
    if digest(zip_path) != checksum or (artifact_dir / "REVISION.txt").read_text().strip() != git("rev-parse", "HEAD"):
        raise ValueError("Windows package differs from the verified revision")
    with zipfile.ZipFile(zip_path) as archive:
        archive.extractall(work)
    payload = work / "AI-Defender"
    if not (payload / "AI-Defender.exe").is_file():
        raise ValueError("Windows launcher missing")
    node_runtime(work, payload / "tools" / "site")
    sign_windows(payload / "AI-Defender.exe", payload / "aidefender-cli.exe")
    icon = work / "setup.ico"
    icon.write_bytes(windows_icon())
    compiler = os.environ.get("AIDEFENDER_MAKENSIS") or shutil.which("makensis")
    if not compiler:
        compiler = Path(os.environ["ProgramFiles(x86)"]) / "NSIS" / "makensis.exe"
    setup = output / f"AI-Defender-{__version__}-windows-x64-Setup.exe"
    call(compiler, f"/DPRODUCT_VERSION={__version__}", f"/DOUTPUT_FILE={setup}", f"/DSETUP_ICON={icon}",
         f"/DPAYLOAD={payload}", ROOT / "scripts/windows-installer.nsi")
    sign_windows(setup)
    return setup


def macos(work, artifact_dir, output):
    identity, profile = mac_signing()
    arch = platform.machine()
    zip_path = artifact_dir / f"AI-Defender-{__version__}-macos-{arch}.zip"
    check_sidecar(zip_path)
    stage = work / "stage"
    call("/usr/bin/ditto", "-x", "-k", zip_path, stage)
    check_revision(stage / "REVISION.txt")
    app = stage / "AI-Defender.app"
    site = app / "Contents" / "Resources" / "site"
    node_runtime(work, site)
    if identity:
        # Keep the original Node.js bytes so runtime verification can use the pinned digest.
        call("/usr/bin/codesign", "--verify", "--strict", site / "node")
        call("/usr/bin/codesign", "--force", "--options", "runtime", "--timestamp", "--sign", identity, app)
    else:
        call("/usr/bin/codesign", "--force", "--sign", "-", app)
    call("/usr/bin/codesign", "--verify", "--deep", "--strict", app)
    (stage / "Applications").symlink_to("/Applications", target_is_directory=True)
    dmg = output / f"AI-Defender-{__version__}-macos-{arch}.dmg"
    call("/usr/bin/hdiutil", "create", "-volname", "AI-Defender", "-srcfolder", stage,
         "-fs", "HFS+", "-format", "UDZO", dmg)
    if identity:
        call("/usr/bin/codesign", "--force", "--timestamp", "--sign", identity, dmg)
        result = subprocess.run(
            ["/usr/bin/xcrun", "notarytool", "submit", str(dmg), "--keychain-profile", profile,
             "--wait", "--output-format", "json"],
            check=True, capture_output=True, text=True, timeout=3600,
        )
        if json.loads(result.stdout).get("status") != "Accepted":
            raise ValueError("Apple notarization did not accept the disk image")
        call("/usr/bin/xcrun", "stapler", "staple", dmg)
        call("/usr/bin/xcrun", "stapler", "validate", dmg)
        call("/usr/bin/codesign", "--verify", dmg)
    call("/usr/bin/hdiutil", "verify", dmg)
    return dmg


def linux(work, artifact_dir, output):
    tar_path = artifact_dir / f"AI-Defender-{__version__}-linux-x86_64.tar.gz"
    check_sidecar(tar_path)
    app_dir = work / "AI-Defender.AppDir"
    payload_dir = app_dir / "usr" / "lib"
    payload_dir.mkdir(parents=True)
    with tarfile.open(tar_path, "r:gz") as archive:
        archive.extractall(payload_dir, filter="data")
    app = payload_dir / "AI-Defender"
    check_revision(app / "REVISION.txt")
    node_runtime(work, app / "tools" / "site")
    (app_dir / "ai-defender.png").write_bytes(shield_png(128))
    (app_dir / ".DirIcon").symlink_to("ai-defender.png")
    (app_dir / "ai-defender.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=AI-Defender\nExec=AI-Defender\n"
        "Icon=ai-defender\nTerminal=false\nCategories=Utility;Security;\n", encoding="utf-8")
    launcher = app_dir / "AppRun"
    launcher.write_text(
        '#!/bin/sh\nset -eu\nroot=$(dirname -- "$(readlink -f -- "$0")")/usr/lib/AI-Defender\n'
        'if [ "${1-}" = "--cli" ]; then\n  shift\n  exec "$root/aidefender-cli" "$@"\nfi\n'
        'exec "$root/AI-Defender" "$@"\n', encoding="utf-8")
    launcher.chmod(0o755)
    tool = work / "appimagetool.AppImage"
    runtime = work / "runtime-x86_64"
    download(APPIMAGE_TOOL, tool, APPIMAGE_TOOL_SHA)
    download(APPIMAGE_RUNTIME, runtime, APPIMAGE_RUNTIME_SHA)
    tool.chmod(0o755)
    image = output / f"AI-Defender-{__version__}-linux-x86_64.AppImage"
    call(tool, "--appimage-extract-and-run", "--no-appstream", "--runtime-file", runtime, app_dir, image,
         env=dict(os.environ, ARCH="x86_64"))
    return image


def check_revision(path):
    if path.read_text(encoding="ascii").strip() != git("rev-parse", "HEAD"):
        raise ValueError("Payload revision mismatch")


def check_sidecar(path):
    if path.with_name(path.name + ".sha256").read_text(encoding="ascii").strip() != f"{digest(path)}  {path.name}":
        raise ValueError(f"Payload checksum mismatch for {path.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path, help="directory produced and verified by scripts/build.py")
    args = parser.parse_args()
    base = args.artifacts.resolve(strict=True)
    builder = {"win32": windows, "darwin": macos, "linux": linux}[sys.platform]
    with TemporaryDirectory(prefix="ad-installer-", dir=base.parent) as temp:
        work = Path(temp)
        artifact = builder(work, base, work)
        target = base / artifact.name
        if target.exists():
            raise FileExistsError(target)
        shutil.move(artifact, target)
        target.with_name(target.name + ".sha256").write_text(f"{digest(target)}  {target.name}\n", encoding="ascii")
        print(f"Packaged {target.name}", flush=True)


if __name__ == "__main__":
    main()
