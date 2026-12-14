"""Verify a trusted local Windows build in disposable directories, without downloading packages."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def run(command, cwd, *, env=None, code=0, timeout=90):
    result = subprocess.run(command, cwd=cwd, env=env, text=True, encoding="utf-8", errors="replace",
                            capture_output=True, timeout=timeout)
    if result.returncode != code:
        raise SystemExit(f"{Path(command[0]).name} returned {result.returncode} instead of {code}\n"
                         f"{result.stdout[-1800:]}\n{result.stderr[-1800:]}")
    return result


def verify_files(root, version):
    commit = run(["git", "rev-parse", "HEAD"], ROOT).stdout.strip()
    require((root / "REVISION.txt").read_text(encoding="ascii").strip() == commit,
            "The release revision does not match the current checkout.")
    expected = {"REVISION.txt", f"AI-Defender-{version}-source.zip",
                f"AI-Defender-{version}-windows-x64.zip", f"ai_defender_local-{version}-py3-none-any.whl"}
    manifest = (root / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines()
    sums = dict(line.split("  ", 1)[::-1] for line in manifest)
    require(set(sums) == expected and len(manifest) == len(expected), "Unexpected checksum inventory.")
    for name, digest in sums.items():
        require(hashlib.sha256((root / name).read_bytes()).hexdigest() == digest, f"Checksum failed: {name}")
    print(f"Verified {len(sums)} checksums and commit {commit}.", flush=True)
    return sums


def unpack(archive, target, folder):
    with zipfile.ZipFile(archive) as package:
        names = set()
        for item in package.infolist():
            name = Path(item.filename)
            key = str(name).casefold()
            require(not name.anchor and name.parts and name.parts[0] == folder and ".." not in name.parts
                    and ":" not in item.filename and key not in names, "Unexpected archive entry.")
            names.add(key)
        package.extractall(target)
    return target / folder


def check_runtime(node, script, scratch, env):
    require(script.is_file(), "Missing packaged HTTPS collector.")
    # With no arguments the collector imports all its dependencies, then rejects the empty input.
    error = run([node, script], scratch, env=env, code=2).stderr
    require("snapshot attestation could not be produced" in error, "Collector did not load.")


def smoke(cli, scratch, env, version, wheel, digest):
    require(run([cli, "--version"], scratch, env=env).stdout.strip() == version, "CLI version mismatch.")
    catalog = json.loads(run([cli, "rules", "--format", "json"], scratch, env=env).stdout)
    for category, minimum in {"project": 100, "infrastructure": 100, "integrity": 10}.items():
        require(catalog["counts"][category] >= minimum, f"Missing checks for {category}.")
    project = scratch / "Мой проект"
    project.mkdir(exist_ok=True)
    config = project / ".npmrc"
    for content, code in ((b"strict-ssl=false\n", 1), (b"strict-ssl=true\n", 0), (b"\xff", 2)):
        config.write_bytes(content)
        result = run([cli, "scan", project, "--strict", "--format", "json"], scratch, env=env, code=code)
        report = json.loads(result.stdout)
        expected = ["CFG-PACKAGE-TLS-VERIFY-OFF"] if code == 1 else []
        require([item["rule"] for item in report["findings"]] == expected, "Unexpected project findings.")
        require(report["incomplete"] == (code == 2) and bool(report["input_gaps"]) == (code == 2),
                "Incorrect incomplete status.")
    result = run([cli, "wheel-integrity", wheel, "--sha256", digest], scratch, env=env)
    audit = json.loads(result.stdout)
    require(audit["status"] == "passed" and audit["verified_files"] > 0, "Invalid release wheel.")
    print(f"{cli.name} {version}: project exit codes 1/0/2, {audit['verified_files']} wheel files verified.",
          flush=True)
    return catalog


def replay(cli, checkout, env, expected):
    result = run([sys.executable, "-B", "-X", "utf8", "tests/verify_rules.py", "--cli", cli],
                 checkout, env=env, timeout=900)
    proof = json.loads(result.stdout)
    require(proof["observed"] == expected["counts"] and proof["external_cli_calls"] > 0
            and not proof["discrepancies"], "Release fixtures disagree with CLI output.")
    print(f"{cli.name}: " + json.dumps(proof), flush=True)


def verify(root, scratch):
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    sums = verify_files(root, version)
    name = f"AI-Defender-{version}"
    checkout = unpack(root / f"{name}-source.zip", scratch, name)
    desktop = unpack(root / f"{name}-windows-x64.zip", scratch, "AI-Defender")
    wheel = root / f"ai_defender_local-{version}-py3-none-any.whl"
    node = shutil.which("node.exe")
    require(node, "Provide Node.js 24+ for the offline module loading check.")
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "NODE_", "PIP_"))}
    clean["PATH"] = str(Path(os.environ["SystemRoot"]) / "System32")
    require(not shutil.which("python.exe", path=clean["PATH"]), "Unexpected Python in the restricted PATH.")
    cli = desktop / "aidefender-cli.exe"
    for file in ("AI-Defender.exe", "START-HERE.txt", "LICENSE", "NOTICE", "LICENSE-Python.txt", "LICENSE-Tk.txt"):
        require((desktop / file).is_file(), f"Missing {file}.")
    check_runtime(node, desktop / "_internal" / "aidefender" / "runtime" / "snapshot_cli.mjs", scratch, clean)
    catalog = smoke(cli, scratch, clean, version, wheel, sums[wheel.name])
    require(catalog == json.loads(run([sys.executable, "-B", "-m", "aidefender", "rules", "--format", "json"],
                                      checkout, env=clean).stdout), "Source archive and Windows catalog differ.")
    replay(cli, checkout, clean, catalog)
    venv = scratch / "wheel-env"
    run([sys.executable, "-I", "-B", "-m", "venv", "--without-pip", venv], scratch)
    python = venv / "Scripts" / "python.exe"
    run([sys.executable, "-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "--python",
         python, "install", "--no-input", "--no-deps", "--no-index", "--no-cache-dir", wheel], scratch)
    runtime = run([python, "-I", "-B", "-c",
                   "from aidefender.server_check import _RUNTIME; import aidefender.desktop; print(_RUNTIME)"],
                  scratch, env=clean)
    script = Path(runtime.stdout.strip())
    require(script.resolve(strict=True).is_relative_to(venv.resolve(strict=True)),
            "Collector is not installed inside the isolated environment.")
    check_runtime(node, script, scratch, clean)
    installed = python.with_name("aidefender.exe")
    require(python.with_name("aidefender-desktop.exe").is_file(), "Missing wheel GUI launcher.")
    require(smoke(installed, scratch, clean, version, wheel, sums[wheel.name]) == catalog,
            "Installed wheel catalog differs from the Windows catalog.")
    replay(installed, checkout, clean, catalog)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="trusted local output from build_release.py")
    args = parser.parse_args()
    require(sys.platform == "win32", "Run on Windows x64.")
    with tempfile.TemporaryDirectory(prefix="ad-verify-") as tmp:
        verify(args.directory.resolve(strict=True), Path(tmp))
    print("Release verification passed.")


if __name__ == "__main__":
    main()
