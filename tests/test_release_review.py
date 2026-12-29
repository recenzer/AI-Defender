"""Exercise release inputs, route review, advisory context and repeat comparisons."""

from collections import defaultdict
from contextlib import redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from aidefender import cli
from aidefender.model import DependencyFinding, Finding
from aidefender.osv_scanner import _fixed_versions, _npm_context
from aidefender.reports import _dependency_group
from aidefender.scan import Scan, scan_project
from aidefender.scan_diff import comparison
from aidefender.source import scan_source
from aidefender.tool_rules import ToolRun

from release_fixtures import check_pair
from test_local_analyzers import _tar


FASTAPI = """from fastapi import FastAPI, Depends
from sqlalchemy.orm import Session
app = FastAPI()
@app.get("/orders/{order_id}")
def show(order_id: int, db: Session = Depends(get_session)):
    return db.get(Order, order_id)
"""
DJANGO = """from django.urls import path
from django.shortcuts import get_object_or_404
def order(request, order_id):
    return get_object_or_404(Order, pk=order_id)
urlpatterns = [path("orders/<int:order_id>/", order)]
"""
EXPRESS = """const express = require('express');
const app = express();
app.get('/orders/:id', async (req, res) => {
  const order = await Order.findById(req.params.id);
  return res.json(order);
});
"""


class ReleaseReviewTests(unittest.TestCase):
    def test_credential_and_startup_code_in_built_artifacts(self):
        check_pair(self, "ARTIFACT-NPM-REGISTRY-CREDENTIAL", "dist/.npmrc",
                   "; build input\n//npm.example.test/:_authToken=synthetic-fixture-token\n",
                   "//npm.example.test/:_authToken=${NPM_TOKEN}\n", line=2)
        check_pair(self, "ARTIFACT-PYTHON-STARTUP-CODE", "dist/example.pth",
                   "packages\nimport site\n", "packages\n# import site\n", line=2)

    def test_release_review_ordinary_cli_entrypoint(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "fast.py").write_text(FASTAPI)
            (root / "express.js").write_text(EXPRESS)
            package = root / "orders"
            package.mkdir()
            (package / "urls.py").write_text(
                'from django.urls import path\nfrom . import views\n'
                'urlpatterns = [path("orders/<int:order_id>/", views.order)]\n'
            )
            (package / "views.py").write_text(
                "from django.shortcuts import get_object_or_404\n"
                "def order(request, order_id):\n    return get_object_or_404(Order, pk=order_id)\n"
            )
            with ZipFile(root / "package.zip", "w") as archive:
                archive.writestr("release/.env", "SAMPLE=placeholder")
                archive.writestr("release/database.sql", "placeholder")
                archive.writestr("release/main.js.map", '{"sourcesContent":["export {}"]}')
                archive.writestr("release/main.js", "const key = '-----BEGIN PRIVATE KEY-----';")
            output = StringIO()
            with redirect_stdout(output):
                result = cli.main(["scan", str(root), "--strict", "--fail-on", "none", "--format", "json"])
            self.assertEqual(result, 0)
            findings = json.loads(output.getvalue())["findings"]
            self.assertEqual(len([item for item in findings if item["rule"].startswith("ARTIFACT-")]), 4)
            self.assertIn(("SRC.DJANGO.OBJECT_AUTHORIZATION_REVIEW", "orders/views.py"),
                          {(item["rule"], item["path"]) for item in findings})
            self.assertIn("SRC.FASTAPI.OBJECT_AUTHORIZATION_REVIEW", {item["rule"] for item in findings})
            self.assertIn("SRC.EXPRESS.OBJECT_AUTHORIZATION_REVIEW", {item["rule"] for item in findings})

    def test_artifact_package_build_directory_image_and_corrected_controls(self):
        for corrected in (False, True):
            with self.subTest(corrected=corrected), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                dist = root / "dist"
                dist.mkdir()
                (dist / "main.js.map").write_text(json.dumps({"sourcesContent": [] if corrected else ["export {}"]}))
                with ZipFile(root / "package.zip", "w") as archive:
                    archive.writestr("release/index.html", "<html></html>")
                    if not corrected:
                        archive.writestr("release/.env", "SAMPLE=placeholder")
                        archive.writestr("release/database.sql", "placeholder")
                layer = BytesIO()
                files = {"app/index.html": b"<html></html>"}
                if not corrected:
                    files["app/server.js"] = b"const key = '-----BEGIN PRIVATE KEY-----';"
                _tar(layer, files)
                _tar(root / "saved.tar", {"manifest.json": b'[{"Config":"config.json","Layers":["1/layer.tar"]}]',
                                          "config.json": b"{}", "1/layer.tar": layer.getvalue()})
                report = scan_project(root)
                self.assertFalse(report.incomplete, report)
                rules = {item.rule for item in report.findings}
                expected = {"ARTIFACT-CREDENTIAL-FILE", "ARTIFACT-PRIVATE-DATA", "ARTIFACT-CLIENT-SOURCE-MAP",
                            "ARTIFACT-EMBEDDED-SECRET"}
                self.assertEqual(rules & expected, set() if corrected else expected)
                self.assertFalse((root / "release").exists())

    def test_archive_path_and_bad_archive_cannot_report_success(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            with ZipFile(root / "package.zip", "w") as archive:
                archive.writestr("../.env", "SAMPLE=placeholder")
            result = scan_project(root)
            self.assertTrue(result.incomplete)
            self.assertEqual(result.tools[0].reason, "deployment_partial")

    def test_build_output_can_be_selected_directly(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name) / "dist"
            root.mkdir()
            (root / ".env").write_text("EXAMPLE=placeholder")
            result = scan_project(root)
            self.assertFalse(result.incomplete)
            self.assertEqual([item.rule for item in result.findings], ["ARTIFACT-CREDENTIAL-FILE"])

    def test_object_lookup_and_condition_filter(self):
        examples = [
            ("app.py", FASTAPI, "SRC.FASTAPI.OBJECT_AUTHORIZATION_REVIEW", "db.get(Order, order_id)",
             "db.query(Order).filter_by(id=order_id, owner_id=current.id).first()"),
            ("urls.py", DJANGO, "SRC.DJANGO.OBJECT_AUTHORIZATION_REVIEW", "pk=order_id", "pk=order_id, owner=request.user"),
            ("app.js", EXPRESS, "SRC.EXPRESS.OBJECT_AUTHORIZATION_REVIEW", "Order.findById(req.params.id)",
             "Order.findOne({_id: req.params.id, owner: req.user.id})"),
        ]
        for path, source, rule, before, after in examples:
            with self.subTest(rule=rule):
                self.assertIn(rule, {item.rule for item in scan_source(path, source)})
                self.assertNotIn(rule, {item.rule for item in scan_source(path, source.replace(before, after))})

    def test_express_unrelated_router_or_middleware_does_not_match(self):
        rules = lambda source: {item.rule for item in scan_source("app.js", source)}
        rule = "SRC.EXPRESS.OBJECT_AUTHORIZATION_REVIEW"
        self.assertNotIn(rule, rules(EXPRESS.replace("require('express')", "require('other')")))
        self.assertNotIn(rule, rules(EXPRESS.replace("async (req", "checkOwner, async (req")))

    def test_repeat_detects_added_removed_and_relocated_finding(self):
        def hit(rule, line):
            return Finding(rule, "medium", "app.py", line, "Description.", "Review.")

        before = Scan([hit("OLD", 1), hit("SAME", 2)], scanned=1)
        after = Scan([hit("SAME", 5), hit("NEW", 6)], scanned=1)
        text = comparison(before, after)
        self.assertIn("Появилось 1   ·   Осталось 1   ·   Ушло из отчёта 1", text[0])
        self.assertEqual([group.caption for group in text[1:]], ["Появилось · 1", "Осталось · 1", "Ушло из отчёта · 1"])
        after.errors = 1
        self.assertFalse(any("OLD" in row for group in comparison(before, after)[1:] for row in group.rows))
        before.tools.append(ToolRun("trivy", "completed", 1, details=("2026-12-12",)))
        after.tools.append(ToolRun("trivy", "completed", 1, details=("2026-12-13",)))
        after.errors = 0
        self.assertFalse(any("OLD" in row for group in comparison(before, after)[1:] for row in group.rows))

    def test_dependency_context_and_fixed_versions(self):
        context = defaultdict(set)
        _npm_context({"packages": {"": {"devDependencies": {"demo": "1"}},
                                  "node_modules/demo": {"version": "1.0", "dev": True},
                                  "node_modules/demo/node_modules/deeper": {"version": "2.0", "dev": True}}}, context)
        self.assertEqual(context[("npm", "demo", "1.0")], {"direct", "dev"})
        self.assertEqual(context[("npm", "deeper", "2.0")], {"transitive", "dev"})
        advisories = [{"id": "CVE-2026-1234", "affected": [{"package": {"name": "demo", "ecosystem": "npm"},
                       "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.1.0"}]},
                                  {"type": "GIT", "events": [{"fixed": "0123abcd"}]}]}]}]
        fixes = _fixed_versions(advisories, {"CVE-2026-1234"}, "npm", "demo")
        self.assertEqual(fixes, ("1.1.0",))
        finding = DependencyFinding("OSV-CVE-2026-1234", "high", "lock", 1, "Example.", "Review.",
                                    "npm", "demo", "1.0", ("lock", "image.tar"),
                                    ("lock", "image", "direct", "dev"), fixes)
        group = _dependency_group([finding])
        self.assertIn("Образ + lock", group.caption)
        self.assertIn("прямая", group.label)
        self.assertIn("1.1.0", group.label)
