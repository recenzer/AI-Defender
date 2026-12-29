"""Exercise workflow deduplication and offline archive scanning through the normal project scan."""

from datetime import datetime, timedelta, timezone
from io import BytesIO
import hashlib
import json
import os
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from aidefender.image_audit import coalesce_dependencies, database_date
from aidefender.model import DependencyFinding, Finding
from aidefender.reports import DependencyGroup, _report
from aidefender.scan import scan_project
from aidefender.tool_files import verified_tool
from aidefender.workflow_audit import _parsed

def _encoded(value):
    return json.dumps(value).encode()

def _tar(target, contents):
    options = {"fileobj": target} if isinstance(target, BytesIO) else {"name": str(target)}
    with tarfile.open(mode="w", **options) as archive:
        for name, value in contents.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(value)
            archive.addfile(entry, BytesIO(value))

def image_fixture(path, *, oci=False, version="3.0.11-1~deb12u2", java=False):
    release = b'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\nNAME="Debian GNU/Linux"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
    packages = f"Package: openssl\nStatus: install ok installed\nSource: openssl\nArchitecture: amd64\nVersion: {version}\n\n".encode() if version else b""
    layer_buffer = BytesIO()
    layer_contents = {"etc/os-release": release, "etc/debian_version": b"12.4\n", "var/lib/dpkg/status": packages}
    if java:
        jar = BytesIO()
        with ZipFile(jar, "w") as archive:
            archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Version: 2.14.1\n")
            archive.writestr("META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties",
                             "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n")
        layer_contents["app/log4j-core-2.14.1.jar"] = jar.getvalue()
    _tar(layer_buffer, layer_contents)
    layer = layer_buffer.getvalue()
    layer_digest = "sha256:" + hashlib.sha256(layer).hexdigest()
    config = _encoded({"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
                       "history": [{"created_by": "test fixture"}], "config": {}})
    config_digest = "sha256:" + hashlib.sha256(config).hexdigest()
    if oci:
        prefix = "application/vnd.oci.image."
        manifest = _encoded({"schemaVersion": 2, "mediaType": prefix + "manifest.v1+json",
                             "config": {"mediaType": prefix + "config.v1+json", "size": len(config), "digest": config_digest},
                             "layers": [{"mediaType": prefix + "layer.v1.tar", "size": len(layer), "digest": layer_digest}]})
        digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
        index = {"schemaVersion": 2, "manifests": [{"mediaType": prefix + "manifest.v1+json", "digest": digest,
                                                  "size": len(manifest), "platform": {"os": "linux", "architecture": "amd64"}}]}
        items = {"oci-layout": _encoded({"imageLayoutVersion": "1.0.0"}), "index.json": _encoded(index),
                 **{"blobs/" + name.replace(":", "/"): data for name, data in
                    ((layer_digest, layer), (config_digest, config), (digest, manifest))}}
    else:
        items = {"manifest.json": _encoded([{"Config": "config.json", "Layers": ["layer.tar"], "RepoTags": ["fixture:local"]}]),
                 "config.json": config, "layer.tar": layer}
    _tar(path, items)



_WORKFLOW = """name: Test
on: push
permissions:
  id-token: write
jobs:
  alpha:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
  beta:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""


class LocalAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def workflow(self, name, content):
        path = self.root / ".github" / "workflows" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_overlap_only_at_same_workflow_location(self):
        path = ".github/workflows/test.yml"

        def item(row):
            return {"ident": "unpinned-uses", "determinations": {"severity": "High"},
                    "locations": [{"symbolic": {"kind": "Primary", "key": {"Local": {"verbatim_path": path}}},
                                   "concrete": {"location": {key: {"row": row} for key in ("start_point", "end_point")}}}]}

        base = Finding("CFG-GHA-MUTABLE-ACTION", "medium", path, 7, "Workflow reference", "Pin reference")
        native = {(base.rule, path): {base}}
        result = sorted(_parsed([item(6), item(8)], {path: 10}, native), key=lambda entry: entry.line)
        self.assertEqual([(entry.rule, entry.line) for entry in result],
                         [(base.rule, 7), ("ZIZMOR-unpinned-uses", 9)])
        self.assertEqual(result[0].sources, ("builtin", "zizmor"))
        self.assertEqual(result[0].severity, "high")
        self.assertEqual(result[1].sources, ("zizmor",))

    def test_project_reports_one_workflow_finding_with_both_sources(self):
        self.workflow("test.yml", "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@main\n")
        path = ".github/workflows/test.yml"
        entry = {"ident": "unpinned-uses", "determinations": {"severity": "High"},
                 "locations": [{"symbolic": {"kind": "Primary", "key": {"Local": {"verbatim_path": path}}},
                                "concrete": {"location": {key: {"row": 3} for key in ("start_point", "end_point")}}}]}
        with patch("aidefender.workflow_audit.verified_tool", return_value="zizmor"), \
                patch("aidefender.workflow_audit.run_json", return_value=[entry]):
            result = scan_project(self.root, local_analyzers=True)
        same_file = [item for item in result.findings if item.path == path]
        self.assertEqual(len(same_file), 1)
        self.assertEqual(same_file[0].sources, ("builtin", "zizmor"))
        self.assertIn("Встроенная проверка · zizmor", _report(result)[2])

    def test_merge_requires_exact_version_and_advisory(self):
        def hit(engine, file, version, severity):
            return DependencyFinding(f"{engine}-CVE-2024-12345", severity, file, 1, engine,
                                     "Update", "npm", "sample", version, (file,))

        entries = [hit("OSV", "package-lock.json", "1.2.3", "medium"),
                   hit("TRIVY", "first.tar", "1.2.3", "high"),
                   hit("TRIVY", "second.tar", "1.2.3", "high"),
                   hit("TRIVY", "third.tar", "1.2.4", "medium")]
        merged = coalesce_dependencies(entries)
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0].locations, ("first.tar", "package-lock.json", "second.tar"))
        self.assertEqual(merged[0].severity, "high")
        self.assertEqual(merged[0].sources, ("osv", "trivy"))
        self.assertEqual(merged[1].version, entries[-1].version)
        self.assertEqual(merged[1].sources, ("trivy",))

    def test_missing_tool_and_database_indicate_incomplete(self):
        image_fixture(self.root / "source.tar")
        self.workflow("workflow.yml", _WORKFLOW)
        with patch.dict(os.environ, {"AIDEFENDER_TOOLS_DIR": str(self.root / "empty-tools")}):
            result = scan_project(self.root, local_analyzers=True)
        self.assertTrue(result.incomplete)
        self.assertEqual({tool.name: tool.status for tool in result.tools},
                         {"zizmor": "incomplete", "trivy": "incomplete", "deployment": "completed"})
        with patch.dict(os.environ, {"AIDEFENDER_TOOLS_DIR": str(self.root / "empty-tools")}), \
                patch("aidefender.image_audit.verified_tool", return_value=self.root / "empty-tools" / "trivy.exe"):
            result = scan_project(self.root, local_analyzers=True)
        self.assertEqual(next(tool.reason for tool in result.tools if tool.name == "trivy"), "trivy_database")

    def test_no_matching_input_skips_optional_tools(self):
        (self.root / "main.py").write_text("print('ok')\n", encoding="utf-8")
        _tar(self.root / "source.tar", {"random.txt": b"not an image"})
        result = scan_project(self.root, local_analyzers=True)
        self.assertFalse(result.incomplete)
        self.assertEqual({tool.name: tool.status for tool in result.tools},
                         {"zizmor": "skipped", "trivy": "skipped", "deployment": "completed"})


@unittest.skipUnless(os.environ.get("AIDEFENDER_TEST_LOCAL_ANALYZERS") == "1", "requires prepared native binaries and Trivy DB")
class NativeLocalAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def workflow(self, name, content):
        path = self.root / ".github" / "workflows" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_offline_zizmor_with_ignore_and_corrected_controls(self):
        self.workflow("test.yml", _WORKFLOW.replace("id-token: write", "id-token: write # zizmor: ignore[excessive-permissions]"))
        (self.root / "zizmor.yml").write_text("rules:\n  excessive-permissions:\n    ignore: ['test.yml']\n", encoding="utf-8")
        result = scan_project(self.root, local_analyzers=True)
        self.assertFalse(result.incomplete, result.tools)
        unpinned = [item.rule for item in result.findings if item.line == 9]
        self.assertEqual(unpinned.count("CFG-GHA-MUTABLE-ACTION") + unpinned.count("ZIZMOR-unpinned-uses"), 1)
        self.assertIn("ZIZMOR-excessive-permissions", {item.rule for item in result.findings})
        fixed = _WORKFLOW.replace("permissions:\n  id-token: write", "permissions: {}").replace(
            "actions/checkout@v4", "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          persist-credentials: false"
        )
        self.workflow("test.yml", fixed)
        result = scan_project(self.root, local_analyzers=True)
        self.assertFalse(result.incomplete, result.tools)
        self.assertEqual(result.findings, [])

    def test_offline_trivy_cve_archive_dedup_folded_and_corrected(self):
        image_fixture(self.root / "original.tar")
        image_fixture(self.root / "oci.tar", oci=True)
        image_fixture(self.root / "updated.tar", version="3.0.17-1~deb12u3")
        # Test matching against the prepared database as of its actual date.
        # The separate stale-database test exercises the real freshness policy.
        updated = database_date(verified_tool("trivy").parent / "cache")
        with patch("aidefender.image_audit.datetime", wraps=datetime) as clock:
            clock.now.return_value = updated
            result = scan_project(self.root, local_analyzers=True)
        self.assertFalse(result.incomplete, result.tools)
        report = next(tool for tool in result.tools if tool.name == "trivy")
        self.assertEqual(report.inputs, 3)
        findings = [item for item in result.findings if item.rule == "TRIVY-CVE-2024-0727"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].locations, ("oci.tar", "original.tar"))
        groups = [part for part in _report(result, fold_dependencies=True)[2] if isinstance(part, DependencyGroup)]
        self.assertTrue(any("openssl" in item.label for item in groups))

    def test_invalid_tar_and_stale_db_keep_valid_image_findings(self):
        _tar(self.root / "bad.tar", {"manifest.json": b'[{"Config": "../config.json", "Layers": ["layer.tar"]}]'})
        image_fixture(self.root / "good.tar")
        with patch("aidefender.image_audit.database_date", return_value=datetime.now(timezone.utc) - timedelta(days=30)):
            result = scan_project(self.root, local_analyzers=True)
        self.assertTrue(result.incomplete)
        self.assertTrue(any(entry.rule.startswith("TRIVY-") for entry in result.findings))
        self.assertEqual(next(run.inputs for run in result.tools if run.name == "trivy"), 1)

    def test_java_without_optional_index_keeps_system_findings(self):
        image_fixture(self.root / "java.tar", java=True)
        result = scan_project(self.root, local_analyzers=True)
        trivy = next(tool for tool in result.tools if tool.name == "trivy")
        self.assertEqual(trivy.reason, "trivy_java_database")
        self.assertTrue(result.incomplete)
        self.assertTrue(any(entry.rule == "TRIVY-CVE-2024-0727" for entry in result.findings))
