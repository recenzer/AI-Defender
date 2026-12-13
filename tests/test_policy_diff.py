import json
import tempfile
import unittest
from itertools import product
from pathlib import Path
from string import ascii_letters, digits

from aidefender.guard import _parse_policy, _permitted, _relative, _sensitive, evaluate
from aidefender.policy_diff import PolicyDiffError, compare_policies


def policy(*rules):
    return {
        "version": 1,
        "allow": [{"action": action, "paths": paths} for action, paths in rules],
    }


def allows(rules, action, path):
    parts = _relative(path, root=action == "list_directory")
    return parts is not None and not _sensitive(parts) and _permitted(rules, action, parts)


def region_includes(change, path):
    action = change["action"]
    included = _parse_policy(policy((action, [change["path"]])))
    if not allows(included, action, path):
        return False
    excluded = change["excluding"]
    return not excluded or not allows(_parse_policy(policy((action, excluded))), action, path)


class PolicyDiffTest(unittest.TestCase):
    def test_exact_to_subtree_excludes_existing_right(self):
        earlier = policy(("read_file", ["src/known.py"]))
        later = policy(("read_file", ["src/**"]))
        diff = compare_policies(earlier, later)
        self.assertEqual(diff["reduced"], [])
        self.assertEqual(diff["broadened"], [{
            "action": "read_file", "path": "src/**", "excluding": ["src/known.py"], "witness": "src",
        }])
        self.assertEqual(json.loads(json.dumps(diff)), diff)

    def test_reverse_change_is_reduction(self):
        earlier = policy(("list_directory", ["src/**"]))
        later = policy(("list_directory", ["src/pkg/**", "src"]))
        diff = compare_policies(earlier, later)
        self.assertEqual(diff["broadened"], [])
        change = diff["reduced"][0]
        self.assertEqual(change["path"], "src/**")
        self.assertEqual(change["excluding"], ["src", "src/pkg/**"])
        self.assertTrue(region_includes(change, "src/other"))
        self.assertFalse(region_includes(change, "src/pkg"))
        self.assertFalse(region_includes(change, "src"))
        self.assertTrue(region_includes(change, change["witness"]))

    def test_redundant_rules_and_order_do_not_change_rights(self):
        earlier = policy(("read_file", ["src/**", "src", "src/x"]),
                         ("list_directory", [".", "src"]),
                         ("read_file", ["src/**"]))
        later = policy(("list_directory", ["src", "."]),
                       ("read_file", ["src/pkg/**", "src/**"]))
        self.assertEqual(compare_policies(earlier, later), {"broadened": [], "reduced": []})

    def test_hard_denials_do_not_count_as_changes(self):
        denied = policy(("read_file", [".ENV.production", "src/.git/**", "secrets/**"]),
                        ("write_file", ["src/token.pem"]))
        self.assertEqual(compare_policies(policy(), denied), {"broadened": [], "reduced": []})
        self.assertEqual(compare_policies(denied, policy()), {"broadened": [], "reduced": []})
        broader = compare_policies(denied, policy(("read_file", ["**"])))["broadened"]
        self.assertEqual(broader[0]["excluding"], [])
        self.assertFalse(region_includes(broader[0], ".ENV.production"))

    def test_credential_shaped_policy_rules_do_not_expose_values_in_diffs(self):
        marker = "glpat-" + "Ac2_" * 5
        blocked = policy(("read_file", [f"src/{marker}.txt", f"src/{marker}/**"]))
        ordinary = policy(("read_file", ["src/ordinary.txt"]))
        delta = compare_policies(blocked, ordinary)
        self.assertEqual(delta["reduced"], [])
        self.assertEqual([entry["witness"] for entry in delta["broadened"]], ["src/ordinary.txt"])
        self.assertEqual(compare_policies(ordinary, blocked)["broadened"], [])
        self.assertNotIn(marker, json.dumps(delta))

    def test_compare_actions_separately_and_preserve_case(self):
        earlier = policy(("read_file", ["SRC/a"]), ("write_file", ["old"]))
        later = policy(("read_file", ["src/a"]), ("list_directory", ["."]))
        diff = compare_policies(earlier, later)
        self.assertEqual({(item["action"], item["path"]) for item in diff["broadened"]},
                         {("read_file", "src/a"), ("list_directory", ".")})
        self.assertEqual({(item["action"], item["path"]) for item in diff["reduced"]},
                         {("read_file", "SRC/a"), ("write_file", "old")})

    def test_workspace_wildcard_excludes_other_subtrees(self):
        earlier = policy(("list_directory", ["src/**", "."]))
        later = policy(("list_directory", ["**"]))
        change = compare_policies(earlier, later)["broadened"][0]
        self.assertEqual(change["path"], "**")
        self.assertEqual(change["excluding"], [".", "src/**"])
        self.assertFalse(region_includes(change, "src/lib"))
        self.assertTrue(region_includes(change, change["witness"]))

    def test_subtree_at_maximum_valid_length_is_exact(self):
        deep = "/".join(["a"] * 64)
        long = "/".join(["x" * 255] * 8)
        earlier = policy(("list_directory", [deep, long]))
        later = policy(("list_directory", [deep + "/**", long + "/**"]))
        self.assertEqual(compare_policies(earlier, later), {"broadened": [], "reduced": []})

    def test_single_character_child_is_found_under_length_limit(self):
        prefix = "/".join(["x" * 255] * 7 + ["x" * 254])
        earlier = policy(("list_directory", [prefix, *(f"{prefix}/{c}" for c in ascii_letters + digits)]))
        later = policy(("list_directory", [prefix + "/**"]))
        change = compare_policies(earlier, later)["broadened"][0]
        self.assertEqual(len(change["witness"]), 2048)
        self.assertTrue(region_includes(change, change["witness"]))

    def test_unsupported_policy_is_rejected(self):
        for invalid in (
            {"version": 2, "allow": []},
            {"version": 1, "allow": [], "deny": []},
            policy(("read_file", ["src/*"])),
            policy(("shell", ["**"])),
            policy(("write_file", ["/absolute"])),
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(PolicyDiffError):
                    compare_policies(policy(), invalid)
                with self.assertRaises(PolicyDiffError):
                    compare_policies(invalid, policy())

    def test_reported_exact_change_agrees_with_guard_on_existing_file(self):
        earlier, later = policy(), policy(("read_file", ["sample.txt"]))
        witness = compare_policies(earlier, later)["broadened"][0]["witness"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / witness).touch()
            request = {"action": "read_file", "path": witness}
            self.assertFalse(evaluate(earlier, request, root).allowed)
            self.assertTrue(evaluate(later, request, root).allowed)

    def test_small_grid_matches_guard_pattern_semantics_in_both_directions(self):
        samples = [
            policy(), policy(("read_file", ["a"])), policy(("read_file", ["a/**"])),
            policy(("read_file", ["**"])), policy(("read_file", ["a/b", "z/**"])),
            policy(("list_directory", ["**"])), policy(("list_directory", [".", "a"])),
            policy(("read_file", ["a/.git/**"]), ("write_file", ["other/**"])),
        ]
        paths = [".", "a", "a/b", "a/b/c", "a/c", "a/.git", "a/.git/x",
                 "z", "z/c", "other", "other/p", ".env.prod"]
        for before, after in product(samples, repeat=2):
            left, right = _parse_policy(before), _parse_policy(after)
            output = compare_policies(before, after)
            self.assertTrue(all(region_includes(change, change["witness"])
                                for change in output["broadened"] + output["reduced"]))
            for action, path in product(("read_file", "write_file", "list_directory"), paths):
                changed = (
                    allows(right, action, path) and not allows(left, action, path),
                    allows(left, action, path) and not allows(right, action, path),
                )
                reported = tuple(any(change["action"] == action and region_includes(change, path)
                                     for change in output[side]) for side in ("broadened", "reduced"))
                self.assertEqual(reported, changed, (before, after, action, path))


if __name__ == "__main__":
    unittest.main()
