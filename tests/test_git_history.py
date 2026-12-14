"""Exercise the local scanner with temporary repositories and fabricated markers."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from aidefender.git_history import _Git, scan_git_history

_GIT = os.environ.get("AIDEFENDER_TEST_GIT")
_FIRST = "ghp_" + "A1" * 20
_COMMIT = "ghp_" + "B2" * 20
_TAG = "ghp_" + "C3" * 20
_BRANCH = "ghp_" + "D4" * 20


@unittest.skipUnless(_GIT and Path(_GIT).is_absolute(), "set AIDEFENDER_TEST_GIT to a trusted absolute Git path")
class GitHistoryTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="aidefender-history-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "fixture"
        self.root.mkdir()
        self.executable = Path(_GIT)
        self.env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Synthetic Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "core.autocrlf", "false")

    def git(self, *args):
        run = subprocess.run([self.executable, *args], cwd=self.root, env=self.env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=10)
        self.assertEqual(run.returncode, 0, "Git fixture setup failed")
        return run.stdout.strip()

    def commit(self, file, content, message="fixture"):
        (self.root / file).write_bytes(content)
        self.git("add", "--", file)
        self.git("commit", "-m", message)

    def test_removed_content_other_ref_commit_and_tag_are_found_without_output_values(self):
        path = "synthetic-private-name.txt"
        self.commit(path, f"one\n{_FIRST}\n".encode())
        self.commit(path, b"clean\n", f"description\n\n{_COMMIT}")
        self.git("tag", "-a", "synthetic-private-tag", "-m", _TAG)
        self.git("switch", "-c", "synthetic-private-branch")
        self.commit("branch.txt", (f"credential={_BRANCH}\n").encode("utf-16"))
        self.git("switch", "main")
        self.git("repack", "-ad")
        self.assertEqual((self.root / path).read_bytes(), b"clean\n")
        self.assertFalse((self.root / "branch.txt").exists())

        result = subprocess.run([sys.executable, "-B", "-m", "aidefender", "git-secrets", self.root,
                                 "--git", self.executable], capture_output=True, timeout=15, check=False)
        self.assertEqual(result.returncode, 1, "History scan did not block the fixture")
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["gaps"], [])
        self.assertEqual(sorted(row["kind"] for row in report["findings"]), ["blob", "blob", "commit", "tag"])
        self.assertEqual(sorted(row["line"] for row in report["findings"] if row["kind"] == "blob"), [1, 2])
        for marker in (_FIRST, _COMMIT, _TAG, _BRANCH, path, "synthetic-private-tag", "synthetic-private-branch"):
            self.assertNotIn(marker.encode(), result.stdout + result.stderr)

    def test_clean_and_empty_histories_have_different_statuses(self):
        empty = scan_git_history(self.root, self.executable)
        self.assertEqual(empty["status"], "incomplete")
        self.assertEqual(empty["gaps"], ["empty_history"])
        self.commit("safe.txt", b"public content\n")
        with patch.dict(os.environ, {"GIT_DIR": str(self.root / "unrelated")}):
            report = scan_git_history(self.root, self.executable)
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["scanned_objects"], 2)

    def test_new_provider_formats_are_found_in_deleted_content(self):
        tokens = ["glpat-" + "Rd7-" * 9 + ".01.012345678", "npm_" + "Sf8" * 12, "sk_" + "live_" + "Tg9" * 8]
        path = "removed.txt"
        self.commit(path, ("\n".join(tokens) + "\n").encode())
        self.commit(path, b"public content\n")
        report = scan_git_history(self.root, self.executable)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["gaps"], [])
        self.assertCountEqual([(item["rule"], item["line"]) for item in report["findings"]], [
            ("secret.gitlab-token", 1), ("secret.npm-token", 2), ("secret.stripe-live-key", 3),
        ])
        for token in tokens:
            self.assertNotIn(token, json.dumps(report))

    def test_bare_repository_and_detached_head(self):
        self.commit("old.txt", _FIRST.encode())
        self.commit("old.txt", b"public content\n")
        bare = self.root.parent / "bare.git"
        self.git("clone", "--bare", "--local", str(self.root), str(bare))
        self.assertEqual(scan_git_history(bare, self.executable)["status"], "blocked")

        self.git("checkout", "--detach")
        self.commit("detached.txt", _BRANCH.encode())
        report = scan_git_history(self.root, self.executable)
        self.assertEqual(report["gaps"], [])
        self.assertEqual(len(report["findings"]), 2)

    def test_partial_clone_checks_metadata_before_using_legacy_git(self):
        self.commit("local.txt", _FIRST.encode())
        self.git("config", "remote.origin.promisor", "true")

        def legacy_git(command):
            command.argv.remove("--no-lazy-fetch")
            return False

        with patch.object(_Git, "supports_no_lazy_fetch", legacy_git), patch.object(_Git, "objects") as objects:
            report = scan_git_history(self.root, self.executable)
        objects.assert_not_called()
        self.assertEqual(report["gaps"], ["partial_history"])
        self.assertEqual(report["findings"], [])

    def test_size_cap_keeps_findings_and_marks_their_coverage_incomplete(self):
        self.commit("credited.txt", _FIRST.encode())
        self.commit("large.txt", b"x" * 4096)
        with patch("aidefender.git_history._MAX_OBJECT_BYTES", 1024):
            report = scan_git_history(self.root, self.executable)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["gaps"], ["object_size_limit"])
        self.assertEqual(len(report["findings"]), 1)

    def test_shallow_history_and_external_metadata_fail_closed(self):
        self.commit("old.txt", _FIRST.encode())
        self.commit("old.txt", b"clean\n")
        (self.root / ".git" / "shallow").write_bytes(self.git("rev-parse", "HEAD") + b"\n")
        report = scan_git_history(self.root, self.executable)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["gaps"], ["shallow_history"])
        self.assertFalse(report["findings"])

        config = self.root / ".git" / "config"
        with config.open("ab") as handle:
            handle.write(b"\n[include]\n path = synthetic-private-filename\n")
        report = scan_git_history(self.root, self.executable)
        self.assertEqual(report["gaps"], ["shallow_history", "unsupported_metadata"])
        self.assertEqual(report["scanned_objects"], 0)
