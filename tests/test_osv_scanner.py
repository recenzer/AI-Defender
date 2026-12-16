"""Verify offline coverage and reporting using local-only fixtures."""

from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from aidefender import osv_scanner
from aidefender.cli import main
from aidefender.scan import scan_project
from aidefender.tool_files import ToolError, verified_tool
from aidefender.reports import _report
from aidefender import ubuntu_osv
from release_fixtures import invoke


def fixture_database(root, *, age=0, ecosystem="PyPI", package="ad-fixture-only"):
    folder = root / "osv-scalibr" / ecosystem
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / "all.zip"
    advisory = {
        "id": "TEST-OSV-0001",
        "aliases": ["CVE-2099-00001"],
        "modified": "2025-01-03T00:00:00Z",
        "published": "2025-01-03T00:00:00Z",
        "summary": "Local synthetic fixture",
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": ecosystem, "name": package}, "versions": ["1.0.0"],
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.1"}]}]}],
    }
    with ZipFile(file, "w") as archive:
        archive.writestr(advisory["id"] + ".json", json.dumps(advisory))
    data = file.read_bytes()
    timestamp = datetime.now(timezone.utc) - timedelta(days=age)
    file.with_suffix(".json").write_text(json.dumps({
        "bytes": len(data), "sha256": sha256(data).hexdigest(),
        "last_modified": format_datetime(timestamp, usegmt=True)
    }), encoding="utf-8")
    return file


class DependencyUnitTests(unittest.TestCase):
    def test_ubuntu_projection_splits_and_preserves_exact_release_and_range(self):
        release = "Ubuntu:24.04:LTS"
        selected = {"package": {"ecosystem": release, "name": "example"},
                    "versions": ["2.0-1ubuntu1"],
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0-1ubuntu2"}]}]}
        other = {"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "example"}}
        unrelated = {"package": {"ecosystem": release, "name": "unrelated"}}
        with TemporaryDirectory() as name:
            root = Path(name)
            source = root / "all.zip"
            with ZipFile(source, "w") as archive:
                for id, entries in (("TEST-ONE", [other, selected]), ("TEST-TWO", [selected]), ("TEST-OTHER", [unrelated])):
                    archive.writestr(id + ".json", json.dumps({"id": id, "affected": entries}))
            with patch.object(ubuntu_osv, "MAX_SHARD_BYTES", 380):
                chunks = ubuntu_osv.ubuntu_chunks(
                    source, root / "chunks", {(release, "example", "2.0-1ubuntu1")}, float("inf"))
            self.assertEqual(len(chunks), 2)
            ids = []
            for chunk in chunks:
                with ZipFile(chunk / "osv-scalibr" / "Ubuntu" / "all.zip") as archive:
                    for member in archive.namelist():
                        record = json.loads(archive.read(member))
                        ids.append(record["id"])
                        self.assertEqual(record["affected"], [selected])
            self.assertEqual(ids, ["TEST-ONE", "TEST-TWO"])

    def test_ubuntu_partial_chunk_keeps_findings_and_never_claims_full_coverage(self):
        key = ("Ubuntu:24.04:LTS", "example", "2.0-1ubuntu1")
        packages = {key: {"ssh"}}
        row = {"package": dict(zip(("ecosystem", "name", "version"), key)),
               "vulnerabilities": [{"id": "UBUNTU-CVE-2099-00001", "aliases": ["CVE-2099-00001"]}]}
        matching = {"results": [{"packages": [row]}]}
        with TemporaryDirectory() as directory:
            path = Path(directory)
            with patch.object(osv_scanner, "ubuntu_chunks", return_value=[path, path]), \
                    patch.object(osv_scanner, "_query", side_effect=[(matching, 1), osv_scanner.ToolError("timeout")]):
                matches, count, reason = osv_scanner._ubuntu_results("fixture", path, packages)
        self.assertEqual((count, reason), (0, "timeout"))
        self.assertEqual([item.rule for item in matches], ["OSV-CVE-2099-00001"])

    def test_only_exact_package_names_are_handed_to_child(self):
        items = osv_scanner.Dependencies()
        items.add("app/requirements.txt", "Example_Pkg[extra]==2.1 # pinned\n-r /out-of-scope.txt\nunpinned>=0.1\n")
        items.add("app/package.json", "{}")
        with patch.object(osv_scanner, "verified_tool", return_value="local-exe"), \
                patch.object(osv_scanner, "_database", return_value=("2026-12-13", True)), \
                patch.object(osv_scanner, "_query", return_value=({"results": []}, 127)) as query:
            status, issues = items.analyze()
        self.assertEqual(status.status, "incomplete")
        self.assertEqual(status.reason, "osv_result")
        self.assertEqual(query.call_args.args[2], {("PyPI", "example-pkg", "2.1"): {"app/requirements.txt"}})
        self.assertEqual(issues, [])

    def test_aliases_deduplicate_but_versions_and_related_ids_do_not(self):
        current = ("PyPI", "test-package", "1.0")
        other = ("PyPI", "test-package", "2.0")
        locations = {current: {"b/requirements.txt", "a/requirements.txt"}, other: {"other/uv.lock"}}
        advisory = {"id": "GHSA-abcd-efgh-ijkl", "aliases": ["CVE-2099-00001"], "related": ["CVE-2099-00004"]}
        second = {"id": "CVE-2099-00001", "aliases": ["OSV-0001"], "database_specific": {"severity": "HIGH"}}
        distinct = {"id": "CVE-2099-00004"}
        def row(key, vulns):
            return {"package": dict(zip(("ecosystem", "name", "version"), key)), "vulnerabilities": vulns}
        result, count = osv_scanner._result(
            {"results": [{"packages": [row(current, [advisory, second, distinct]), row(other, [second])]}]}, locations)
        self.assertEqual(count, 2)
        self.assertEqual([x.rule for x in result].count("OSV-CVE-2099-00001"), 2)
        self.assertEqual(len(result), 3)
        self.assertIn("GHSA", next(x.message for x in result if x.path == "a/requirements.txt" and x.severity == "high"))

    def test_queries_selected_ecosystems_from_managed_and_bundled_caches(self):
        python = ("PyPI", "fixture", "1.0.0")
        npm = ("npm", "fixture", "1.0.0")
        packages = {python: {"requirements.txt"}, npm: {"package-lock.json"}}
        with TemporaryDirectory() as name:
            root = Path(name).resolve()
            managed, bundled = root / "managed", root / "bundled"
            bad = fixture_database(managed, ecosystem="PyPI")
            bad.write_bytes(b"x" * bad.stat().st_size)
            fixture_database(bundled, ecosystem="PyPI")
            fixture_database(managed, ecosystem="npm")

            def query(_exe, cache, selected):
                self.assertEqual(selected, {npm: packages[npm]} if cache == managed else {python: packages[python]})
                rows = [{"package": dict(zip(("ecosystem", "name", "version"), key)),
                         "vulnerabilities": []} for key in selected]
                return {"results": [{"packages": rows}]}, 0

            with (
                patch.object(osv_scanner, "database_caches", return_value=(managed, bundled)),
                patch.object(osv_scanner, "verified_tool", return_value="local-exe"),
                patch.object(osv_scanner, "_query", side_effect=query) as queried,
            ):
                run, findings = osv_scanner.analyze_packages(packages)
            self.assertEqual(run.status, "completed")
            self.assertEqual(queried.call_count, 2)
            self.assertEqual(findings, [])

    def test_missing_unsupported_and_corrupt_packages_are_distinct(self):
        stack = osv_scanner.Dependencies()
        self.assertEqual(stack.analyze()[0].reason, "osv_no_lock")
        stack.add("project/pyproject.toml", "")
        self.assertEqual(stack.analyze()[0].status, "incomplete")
        stack.add("project/requirements.txt", "# no dependencies")
        self.assertEqual(stack.analyze()[0].reason, "osv_empty")
        stack.add("project/requirements.txt", "ad-fixture-only==1.0.0")
        with TemporaryDirectory() as name, patch.dict("os.environ", {"AIDEFENDER_OSV_CACHE": name}):
            with patch.object(osv_scanner, "verified_tool", return_value="local-exe"), \
                 patch.object(osv_scanner, "_query") as query:
                self.assertEqual(stack.analyze()[0].reason, "osv_database")
                file = fixture_database(Path(name))
                file.write_bytes(b"x" * file.stat().st_size)
                self.assertEqual(stack.analyze()[0].reason, "osv_database")
                query.assert_not_called()


def _have_osv():
    try:
        verified_tool("osv")
    except ToolError:
        return False
    return True


@unittest.skipUnless(_have_osv(), "the prepared pinned OSV binary is required")
class DependencyIntegrationTests(unittest.TestCase):
    def test_composer_lock_with_extended_offline_cli(self):
        package = "example/ad-fixture-only"
        with TemporaryDirectory() as name:
            root = Path(name).resolve()
            work = root / "project"
            work.mkdir()
            cache = root / "db"
            fixture_database(cache, ecosystem="Packagist", package=package)
            lockfile = work / "composer.lock"
            with patch.dict("os.environ", {"AIDEFENDER_OSV_CACHE": str(cache)}):
                for version, exit_code in [("v1.0.0", 1), ("v1.0.1", 0)]:
                    with self.subTest(version=version):
                        payload = json.dumps({"packages": [{"name": package, "version": version}], "packages-dev": []})
                        lockfile.write_text(payload, encoding="utf-8")
                        code, output, error = invoke("scan", work, "--extended", "--osv", "--local-analyzers",
                                                     "--strict", "--format", "json")
                        self.assertEqual(error, "")
                        report = json.loads(output)
                        self.assertEqual((code, report["incomplete"]), (exit_code, False), report["tools"])
                        osv = next(tool for tool in report["tools"] if tool["name"] == "osv")
                        self.assertEqual((osv["status"], osv["inputs"], osv["findings"]), ("completed", 1, exit_code))
                        self.assertEqual([item["rule"] for item in report["findings"]],
                                         ["OSV-CVE-2099-00001"] if exit_code else [])
                        if exit_code:
                            finding = report["findings"][0]
                            self.assertEqual((finding["ecosystem"], finding["package"], finding["version"], finding["path"]),
                                             ("Packagist", package, version, "composer.lock"))
                            self.assertEqual(finding["sources"], ["osv"])
                        self.assertEqual({path.name: path.read_text(encoding="utf-8") for path in work.iterdir()},
                                         {lockfile.name: payload})

    def test_real_osv_and_no_network_configuration(self):
        with TemporaryDirectory() as name:
            root = Path(name).resolve()
            work = root / "project"
            work.mkdir()
            fixture_database(root / "db")
            # Config inside the project must never hide an advisory.
            (work / "osv-scanner.toml").write_text("[[IgnoredVulns]]\nid='TEST-OSV-0001'\n", encoding="utf-8")
            requirements = work / "requirements.txt"
            with patch.dict("os.environ", {"AIDEFENDER_OSV_CACHE": str(root / "db")}):
                for version in ("1.0.0", "1.0.1"):
                    requirements.write_text("ad-fixture-only==" + version + "\n", encoding="utf-8")
                    scan = scan_project(work, osv=True)
                    self.assertFalse(scan.incomplete, scan.tools)
                    expected = ["OSV-CVE-2099-00001"] if version == "1.0.0" else []
                    self.assertEqual([f.rule for f in scan.findings if f.rule.startswith("OSV-")], expected)
                    self.assertIn("OSV-Scanner", _report(scan)[2])
                    self.assertEqual(scan.tools[0].inputs, 1)
                fixture_database(root / "db", age=30)
                requirements.write_text("ad-fixture-only==1.0.0\n", encoding="utf-8")
                with patch("sys.stdout"):
                    self.assertEqual(main(["scan", str(work), "--osv", "--strict", "--format", "json"]), 2)
                scan = scan_project(work, osv=True)
                self.assertEqual(scan.tools[0].reason, "osv_stale")
                self.assertIn("OSV-CVE-2099-00001", [f.rule for f in scan.findings])
                fixture_database(root / "db")
                (work / "package-lock.json").write_text(json.dumps({
                    "lockfileVersion": 3, "packages": {"node_modules/demo-only": {"version": "1.1.1"}}
                }), encoding="utf-8")
                scan = scan_project(work, osv=True)
                self.assertEqual(scan.tools[0].reason, "osv_database")
                self.assertEqual(scan.tools[0].inputs, 1)
                self.assertIn("OSV-CVE-2099-00001", [f.rule for f in scan.findings])
