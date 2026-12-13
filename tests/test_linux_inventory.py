"""Local fixtures for authenticated Linux inventory and offline CVE reports."""

from datetime import datetime, timezone
from email.utils import format_datetime
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from aidefender import reports, server_check
from aidefender import linux_inventory as linux
from aidefender.osv_scanner import _result, analyze_packages
from aidefender.tool_files import OSV_FILE, tools_dir


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
DEBIAN = b'ID=debian\nVERSION_ID="12"\n'
UBUNTU = b'ID=ubuntu\nVERSION_ID="24.04"\n'
ALPINE = b"ID=alpine\nVERSION_ID=3.22.1\n"
STATUS = (b"Package: libfixture\nSource: fixture-cve (1:1.0~rc1-1)\n"
          b"Version: 1:1.0~rc1-1+b1\nStatus: hold ok installed\n\n"
          b"Package: already-removed\nVersion: 1.0\nStatus: deinstall ok config-files\n\n")
APK = b"P:libfixture\nV:1.0-r0\no:fixture-cve\n\n"
VULN = "OSV-CVE-2099-00101"


def tar_bytes(name, data, *, link=False, multiple=False):
    output = BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        item = tarfile.TarInfo(name)
        if link:
            item.type = tarfile.SYMTYPE
            item.linkname = "/outside"
            archive.addfile(item)
        else:
            item.size = len(data)
            archive.addfile(item, BytesIO(data))
        if multiple:
            archive.addfile(tarfile.TarInfo("another"))
    return output.getvalue()


def fixture_database(cache, family, ecosystem, introduced, fixed):
    path = cache / "osv-scalibr" / family / "all.zip"
    path.parent.mkdir(parents=True)
    metadata = {
        "id": "TEST-OSV-011", "aliases": ["CVE-2099-00101"],
        "modified": "2025-01-03T00:00:00Z", "published": "2025-01-03T00:00:00Z",
        "summary": "Local synthetic fixture", "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": ecosystem, "name": "fixture-cve"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}],
                      "versions": [introduced]}],
    }
    with ZipFile(path, "w") as archive:
        archive.writestr("TEST-OSV-011.json", json.dumps(metadata))
    stamp = format_datetime(datetime.now(timezone.utc), usegmt=True)
    path.with_suffix(".json").write_text(json.dumps({
        "bytes": path.stat().st_size, "sha256": sha256(path.read_bytes()).hexdigest(),
        "last_modified": stamp,
    }), encoding="utf-8")


class Parsers(unittest.TestCase):
    def test_vendor_cve_ids_are_normalized_and_redundant_bulletins_are_hidden(self):
        key = ("Debian:12", "fixture", "1.0")
        payload = {"results": [{"packages": [{
            "package": {"ecosystem": key[0], "name": key[1], "version": key[2]},
            "vulnerabilities": [
                {"id": "DEBIAN-CVE-2099-00101"},
                {"id": "DSA-1001-1", "upstream": ["CVE-2099-00101", "DEBIAN-CVE-2099-00101"]},
                {"id": "DSA-1002-1", "upstream": ["CVE-2099-00101", "CVE-2099-00102"]},
            ],
        }]}]}
        findings, checked = _result(payload, {key: {"fixture"}})
        self.assertEqual(checked, 1)
        self.assertEqual({item.rule for item in findings}, {VULN, "OSV-DSA-1002-1"})

    def test_ubuntu_projection_keeps_public_lts_ranges(self):
        from scripts.prepare_osv import compact_ubuntu

        with TemporaryDirectory() as name:
            source = Path(name, "upstream.tar.xz")
            output = Path(name, "out.zip")
            event = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1-0ubuntu1"}]}
            advisory = {"id": "CVE-2099-00101", "aliases": ["OSV-001"], "details": "Long vendor description",
                        "affected": [{"package": {"ecosystem": eco, "name": "fixture"}, "ranges": [event]}
                                     for eco in ("Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS", "Ubuntu:25.04")]}
            data = json.dumps(advisory).encode()
            with tarfile.open(source, "w:xz") as archive:
                entry = tarfile.TarInfo("osv/cve/CVE-2099-00101.json")
                entry.size = len(data)
                archive.addfile(entry, BytesIO(data))
            compact_ubuntu(source, output)
            with ZipFile(output) as cached:
                result = json.loads(cached.read("CVE-2099-00101.json"))
            self.assertEqual(len(result["affected"]), 1)
            self.assertEqual(result["affected"][0]["package"]["ecosystem"], "Ubuntu:24.04:LTS")
            self.assertEqual(result["affected"][0]["ranges"], [event])
            self.assertEqual(result["aliases"], ["OSV-001"])
            self.assertNotIn("details", result)

    def test_release_is_data_and_dpkg_uses_the_source_name_and_version(self):
        distro = linux.distribution(DEBIAN + b'SOMETHING="$(not a command)"\n')
        items, omissions = linux.identities(STATUS, distro)
        self.assertEqual(items, {("Debian:12", "fixture-cve", "1:1.0~rc1-1")})
        self.assertEqual(omissions, 0)
        self.assertEqual(linux.distribution(UBUNTU).ecosystem, "Ubuntu:24.04:LTS")
        with self.assertRaisesRegex(linux.InventoryUnavailable, "unsupported"):
            linux.distribution(b"ID=derivative\nID_LIKE=debian\nVERSION_ID=12\n")
        with self.assertRaisesRegex(linux.InventoryUnavailable, "inventory"):
            linux.distribution(DEBIAN + b"ID=ubuntu\n")

    def test_alpine_uses_origin_and_rejects_malformed_package_data(self):
        distro = linux.distribution(ALPINE)
        packages, omitted = linux.identities(APK + b"P:broken\n\n", distro)
        self.assertEqual(packages, {("Alpine:v3.22", "fixture-cve", "1.0-r0")})
        self.assertEqual(omitted, 1)
        with self.assertRaisesRegex(linux.InventoryUnavailable, "empty"):
            linux.identities(b"P:broken\n", distro)

    def test_tar_allows_one_named_regular_file_only(self):
        name = "/etc/os-release"
        self.assertEqual(linux.single_tar_file(tar_bytes("os-release", DEBIAN), name, 2048), DEBIAN)
        for blob in (tar_bytes("os-release", DEBIAN, link=True), tar_bytes("/os-release", DEBIAN),
                     tar_bytes("../os-release", DEBIAN), tar_bytes("os-release", DEBIAN, multiple=True), b"garbage"):
            with self.assertRaises(linux.InventoryUnavailable):
                linux.single_tar_file(blob, name, 2048)

    def test_check_server_omits_inventory_when_disabled_and_imports_no_network_commands(self):
        with patch.object(server_check, "_remote", return_value=(0, b"0\n", None)) as remote:
            report = server_check._inspect_docker("host", cve=False)
        self.assertEqual(report.containers, 0)
        self.assertEqual(remote.call_count, 1)
        self.assertNotIn("container cp", remote.call_args.args[1])
        with patch.object(server_check, "_remote", return_value=(255, b"", "ssh_login")) as remote:
            result = server_check._inspect_ssh("host", None, None, cve=True)
        self.assertEqual(result.issue, "ssh_login")
        self.assertEqual(remote.call_count, 1)


@unittest.skipUnless((tools_dir() / "osv" / OSV_FILE.filename).is_file(),
                     "the prepared pinned Windows OSV binary is required")
class OfflineLinuxIntegration(unittest.TestCase):
    def test_actual_matcher_distinguishes_distribution_and_fixed_versions(self):
        cases = [
            ("Debian", "Debian:12", "1:1.0~rc1-1", "1:1.0-1"),
            ("Ubuntu", "Ubuntu:24.04:LTS", "1.0-0ubuntu1", "1.0-0ubuntu1.1"),
            ("Alpine", "Alpine:v3.22", "1.0-r0", "1.0-r1"),
        ]
        with TemporaryDirectory() as name, patch.dict("os.environ", {"AIDEFENDER_OSV_CACHE": name}):
            entries = {}
            for family, ecosystem, bad, fixed in cases:
                fixture_database(Path(name), family, ecosystem, bad, fixed)
                entries[(ecosystem, "fixture-cve", bad)] = {"synthetic old package"}
                entries[(ecosystem, "fixture-cve", fixed)] = {"synthetic corrected package"}
            run, matches = analyze_packages(entries)
            self.assertEqual(run.status, "completed", run)
            self.assertEqual(run.inputs, 6)
            self.assertEqual({(item.ecosystem, item.version) for item in matches},
                             {(eco, bad) for _, eco, bad, _ in cases})
            self.assertTrue(all(item.rule == VULN for item in matches))

    def test_ssh_and_docker_use_read_only_collectors_and_group_locations(self):
        ssh = (EXAMPLES / "ssh-snapshot.txt").read_bytes() + b"\nkbdinteractiveauthentication no\n"
        snapshot = json.loads((EXAMPLES / "container-snapshot.json").read_bytes())
        left = {**snapshot, "Id": "a" * 64, "Name": "/left"}
        right = {**snapshot, "Id": "b" * 64, "Name": "/right"}
        no_os = {**snapshot, "Id": "c" * 64, "Name": "/distroless"}
        lines = b"3\n" + b"\n".join(json.dumps(item).encode() for item in (left, right, no_os))
        calls = []

        def capture(host, command, port, identity, **options):
            calls.append(command)
            if command == server_check._SSHD_COMMAND:
                return 0, ssh, None
            if "container inspect" in command:
                self.assertIn('json .Id', command)
                return 0, lines, None
            if "LC_ALL=C cat -- " in command:
                self.assertIn("max_output", options)
                return 0, DEBIAN if "os-release" in command else STATUS, None
            if "container cp" in command:
                self.assertIn("max_output", options)
                if "c" * 64 in command:
                    return 1, b"", None
                if command.endswith(":/etc/os-release -"):
                    return 0, tar_bytes("os-release", b"", link=True), None
                if command.endswith(":/usr/lib/os-release -"):
                    return 0, tar_bytes("os-release", DEBIAN), None
                self.assertTrue(command.endswith(":/var/lib/dpkg/status -"))
                return 0, tar_bytes("status", STATUS), None
            self.fail(f"unexpected command: {command}")

        target = server_check.ServerTarget(None, "demo", include_web=False, check_cve=True)
        with TemporaryDirectory() as name, patch.dict("os.environ", {"AIDEFENDER_OSV_CACHE": name}), \
                patch.object(server_check, "_remote", side_effect=capture):
            fixture_database(Path(name), "Debian", "Debian:12", "1:1.0~rc1-1", "1:1.0-1")
            result = server_check.check_server(target)
        self.assertEqual([item.rule for item in result.ssh.findings], [VULN])
        self.assertEqual([item.rule for item in result.docker.findings], [VULN])
        self.assertFalse(any("container exec" in command for command in calls))
        self.assertIn("Пакеты ОС по SSH", result.ssh.findings[0].locations)
        self.assertEqual(result.docker.findings[0].locations, ("Контейнер left", "Контейнер right"))
        title, _, blocks = reports._report_server(result, target, fold_dependencies=True)
        self.assertEqual(title, "Проверка неполная")
        groups = [part for part in blocks if isinstance(part, reports.DependencyGroup)]
        self.assertEqual(len(groups), 2)
        self.assertIn("Контейнер left, Контейнер right", groups[1].rows[0])
        self.assertTrue(any("distroless" in section for section in blocks if isinstance(section, str)))
