import os
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from aidefender.guard import _is_link, evaluate


def policy(*rules):
    return {
        "version": 1,
        "allow": [{"action": action, "paths": paths} for action, paths in rules],
    }


class GuardTest(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.area = Path(area.name)
        self.root = self.area / "workspace"
        self.root.mkdir()
        (self.root / "src").mkdir()
        (self.root / "src" / "main.py").write_text("print(1)", encoding="utf-8")
        (self.root / "scratch").mkdir()
        self.allow = policy(
            ("read_file", ["src/**"]),
            ("write_file", ["scratch/**"]),
            ("list_directory", [".", "src"]),
        )

    def ask(self, action, path, *, rules=None, root=None):
        return evaluate(
            self.allow if rules is None else rules,
            {"action": action, "path": path},
            self.root if root is None else root,
        )

    def test_is_serializable(self):
        result = self.ask("read_file", "src/main.py")
        self.assertEqual(asdict(result), {"allowed": True, "reason": "allowed"})

    def test_default_deny_and_action_scope(self):
        self.assertFalse(self.ask("read_file", "src/main.py", rules=policy()).allowed)
        self.assertEqual(self.ask("write_file", "src/main.py").reason, "not_allowed")
        for action in ("shell", "fetch_url", "send_message", "delete_file", "deploy"):
            with self.subTest(action=action):
                self.assertEqual(self.ask(action, "src/main.py").reason, "action_denied")

    def test_reads_and_writes_have_the_right_object_types(self):
        self.assertTrue(self.ask("list_directory", ".").allowed)
        self.assertTrue(self.ask("list_directory", "src").allowed)
        self.assertEqual(self.ask("read_file", "src").reason, "path_type_denied")
        self.assertEqual(self.ask("read_file", "src/main.py/child").reason, "path_type_denied")
        self.assertEqual(self.ask("read_file", "src/missing").reason, "path_missing")
        self.assertTrue(self.ask("write_file", "scratch/new.txt").allowed)
        self.assertEqual(self.ask("write_file", "scratch/missing/new.txt").reason, "path_missing")
        self.assertFalse((self.root / "scratch" / "new.txt").exists())

    def test_posix_and_windows_ambiguous_path_forms(self):
        for path in (
            "", "../outside.txt", "src/../main.py", "src//main.py", "src/./main.py",
            "src/main.py/", "/Users/user/demo", "D:/Workspace/demo", "C:main.py",
            "//server/share/a", "src\\main.py", "src/main.py:secret", "src/main.py.",
            "src/test ", "src/NUL.txt", "src/lpt¹.txt", "src/coN .txt",
            "src/MAIN~1.py", "src/control\x00.py",
        ):
            with self.subTest(path=path):
                result = self.ask("read_file", path, rules=policy(("read_file", ["**"])))
                self.assertEqual(result.reason, "invalid_path")

    def test_sensitive_paths_refuse_even_broadly_allowed_actions(self):
        allow_all = policy(("read_file", ["**"]), ("write_file", ["**"]))
        for path in (".git/config", ".ENV.production", "src/secrets/x", "src/a.PEM",
                     "src/Credentials.json", ".aws/config", ".ssh/settings"):
            with self.subTest(path=path):
                for action in ("read_file", "write_file"):
                    self.assertEqual(self.ask(action, path, rules=allow_all).reason,
                                     "sensitive_path")

    def test_credential_shaped_path_is_denied_before_the_operation(self):
        marker = "npm_" + "Ac2" * 12
        folder = self.root / "src" / marker
        folder.mkdir()
        (folder / "ordinary.txt").write_text("ordinary project data", encoding="utf-8")
        rules = policy(("read_file", ["**"]), ("write_file", ["**"]), ("list_directory", ["**"]))
        for action, path in (
            ("read_file", f"src/{marker}/ordinary.txt"),
            ("write_file", f"src/{marker}.txt"),
            ("list_directory", f"src/{marker}"),
        ):
            with self.subTest(action=action):
                self.assertEqual(asdict(self.ask(action, path, rules=rules)),
                                 {"allowed": False, "reason": "sensitive_path"})
        self.assertTrue(self.ask("read_file", "src/main.py", rules=rules).allowed)

    def test_recursive_scope_does_not_match_sibling_prefix(self):
        (self.root / "src-other").mkdir()
        (self.root / "src-other" / "main.py").write_text("print(2)", encoding="utf-8")
        self.assertEqual(self.ask("read_file", "src-other/main.py").reason, "not_allowed")

    def test_invalid_policy_fails_closed_even_after_valid_rule(self):
        for invalid in (
            {"version": True, "allow": []},
            policy(("read_file", ["src/**"]), ("shell", ["**"])),
            policy(("read_file", ["src/*.py"])),
            policy(("read_file", [])),
            policy(("list_directory", ["./**"])),
        ):
            with self.subTest(invalid=invalid):
                self.assertEqual(self.ask("read_file", "src/main.py", rules=invalid).reason,
                                 "invalid_policy")

    def test_extra_request_fields_and_missing_workspace_are_rejected(self):
        result = evaluate(self.allow, {"action": "read_file", "path": "src/main.py",
                                       "ignored": "extra"}, self.root)
        self.assertEqual(result.reason, "invalid_request")
        self.assertEqual(self.ask("read_file", "src/main.py", root=self.area / "missing").reason,
                         "invalid_workspace")

    def test_hardlink_is_rejected_if_supported(self):
        outside = self.area / "outside.txt"
        outside.write_text("test data", encoding="utf-8")
        try:
            os.link(outside, self.root / "src" / "link.txt")
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Hard links unavailable: {error}")
        self.assertEqual(self.ask("read_file", "src/link.txt").reason, "path_type_denied")

    def test_multiple_file_links_are_rejected(self):
        guarded = self.root.resolve() / "src" / "main.py"
        original = Path.lstat

        def fake_lstat(path):
            info = original(path)
            if path == guarded:
                return SimpleNamespace(st_mode=info.st_mode, st_nlink=2)
            return info

        with patch.object(Path, "lstat", fake_lstat):
            self.assertEqual(self.ask("read_file", "src/main.py").reason, "path_type_denied")

    def test_nested_symlink_is_rejected_if_supported(self):
        outside = self.area / "different"
        outside.mkdir()
        (outside / "new.txt").write_text("test data", encoding="utf-8")
        try:
            (self.root / "src" / "alias").symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symbolic links unavailable: {error}")
        self.assertEqual(self.ask("read_file", "src/alias/new.txt").reason, "link_denied")

    def test_windows_reparse_attribute_is_rejected(self):
        self.assertTrue(_is_link(SimpleNamespace(st_mode=0o040000, st_file_attributes=0x400)))


if __name__ == "__main__":
    unittest.main()
