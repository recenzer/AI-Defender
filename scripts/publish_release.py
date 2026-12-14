"""Validate the installer allowlist and publish only those four files on GitHub."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
SUFFIXES = (
    "windows-x64-Setup.exe",
    "macos-arm64.dmg",
    "macos-x86_64.dmg",
    "linux-x86_64.AppImage",
)


def checksum(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def release_files(directory, version):
    files = {}
    for suffix in SUFFIXES:
        filename = f"AI-Defender-{version}-{suffix}"
        matches = list(directory.rglob(filename))
        if len(matches) != 1 or not matches[0].is_file():
            raise ValueError(f"Expected one release installer named {filename}.")
        installer = matches[0]
        digest = checksum(installer)
        sidecar = installer.with_name(filename + ".sha256")
        if sidecar.read_text(encoding="ascii").strip() != f"{digest}  {filename}":
            raise ValueError(f"Checksum mismatch: {filename}.")
        files[filename] = (installer, f"sha256:{digest}")
    return files


def gh(*args, payload=None):
    return subprocess.run(
        ["gh", *args], input=json.dumps(payload) if payload is not None else None,
        stdout=subprocess.PIPE, text=True, encoding="utf-8", check=True,
    ).stdout


def release_notes(tag):
    log = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    match = re.search(rf"(?ms)^## {re.escape(tag[1:])}(?:[ \t][^\n]*)?\n(.*?)(?=^## |\Z)", log)
    if match is not None:
        return {"body": match.group(1).strip()}
    return {"generate_release_notes": True}


def draft_release(repo, tag, revision):
    base = f"repos/{repo}"
    refs = json.loads(gh("api", f"{base}/git/matching-refs/tags/{tag}"))
    if any(ref["ref"] == f"refs/tags/{tag}" for ref in refs):
        commit = json.loads(gh("api", f"{base}/commits/{tag}"))["sha"]
        if commit != revision:
            raise ValueError(f"The existing tag {tag} points to a different commit.")

    pages = json.loads(gh("api", "--paginate", "--slurp", f"{base}/releases?per_page=100"))
    for release in (item for page in pages for item in page):
        if release["tag_name"] == tag:
            if release["draft"] and release["target_commitish"] != revision:
                raise ValueError("The existing draft points to a different commit.")
            return release

    payload = {
        "tag_name": tag,
        "target_commitish": revision,
        "name": f"AI-Defender {tag[1:]}",
        "draft": True,
        **release_notes(tag),
    }
    return json.loads(gh("api", "--method", "POST", f"{base}/releases", "--input", "-", payload=payload))


def upload_installers(repo, tag, release, files):
    endpoint = f"repos/{repo}/releases/{release['id']}"
    for attempt in range(3):
        assets = json.loads(gh("api", f"{endpoint}/assets?per_page=100"))
        remaining = dict(files)
        for asset in assets:
            name = asset["name"]
            if name not in files:
                raise ValueError(f"Unexpected attachment in {tag}: {name}.")
            if asset["state"] == "starter" and asset["size"] == 0 and release["draft"]:
                gh("api", "--method", "DELETE", f"repos/{repo}/releases/assets/{asset['id']}")
                continue
            if asset["state"] != "uploaded" or asset["digest"] != files[name][1]:
                raise ValueError(f"Existing attachment does not match the verified build: {name}.")
            del remaining[name]
        if not remaining:
            return
        if not release["draft"]:
            raise ValueError("The published release is missing verified installers.")
        try:
            gh("release", "upload", tag, *(str(item[0]) for item in remaining.values()), "--repo", repo)
        except subprocess.CalledProcessError:
            if attempt == 2:
                raise
            continue
        break

    assets = json.loads(gh("api", f"{endpoint}/assets?per_page=100"))
    if {a["name"]: a["digest"] for a in assets if a["state"] == "uploaded"} != {
        name: item[1] for name, item in files.items()
    } or len(assets) != len(files):
        raise ValueError("GitHub did not return the four verified installers.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path, help="directory containing the verified installer artifacts")
    parser.add_argument("--publish", metavar="OWNER/REPOSITORY", help="publish a release after verifying the four files")
    args = parser.parse_args()
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    files = release_files(args.artifacts.resolve(strict=True), version)
    print("\n".join(files), flush=True)
    if not args.publish:
        return

    tag = f"v{version}"
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    release = draft_release(args.publish, tag, revision)
    upload_installers(args.publish, tag, release, files)
    if release["draft"]:
        gh("release", "edit", tag, "--draft=false", "--latest", "--repo", args.publish)
    print(f"https://github.com/{args.publish}/releases/tag/{tag}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Release failed: {error}")
