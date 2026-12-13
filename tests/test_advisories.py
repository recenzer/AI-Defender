import json
import unittest
from unittest.mock import patch

from aidefender import python_versions
from aidefender.advisories import AdvisoryDataError, match_advisories


_STAMP = "2026-01-02T03:04:05Z"


def inventory(*rows):
    return {
        "packages": [
            {"ecosystem": ecosystem, "name": name, "version": version}
            for ecosystem, name, version in rows
        ],
        "lockfiles": ["example.lock"],
    }


def entry(ecosystem="npm", name="fixture", versions=("1.2.3",), kinds=()):
    return {
        "package": {"ecosystem": ecosystem, "name": name},
        "versions": list(versions),
        "ranges": [
            {"type": kind, "events": [{"introduced": "0"}]}
            for kind in kinds
        ],
    }


def advisory(identifier="OSV-TEST-1", *, modified=_STAMP, affected=None, **extra):
    return {
        "id": identifier,
        "modified": modified,
        "affected": [entry()] if affected is None else affected,
        **extra,
    }


def semver_entry(*timeline, versions=()):
    return {**entry(versions=versions), "ranges": [{"type": "SEMVER", "events": list(timeline)}]}


def range_report(timeline, *versions):
    packages = inventory(*( ("npm", "fixture", version) for version in versions ))
    return match_advisories(packages, [advisory(affected=[semver_entry(*timeline)])])


def pypi_entry(*timeline, versions=()):
    return {
        **entry(ecosystem="PyPI", versions=versions),
        "ranges": [{"type": "ECOSYSTEM", "events": list(timeline)}],
    }


def pypi_report(timeline, *versions):
    packages = inventory(*(("PyPI", "fixture", version) for version in versions))
    return match_advisories(packages, [advisory(affected=[pypi_entry(*timeline)])])


class AdvisoryTest(unittest.TestCase):
    def test_exact_match_uses_identifiers_without_narrative_or_references(self):
        packages = inventory(("npm", "fixture", "1.2.3"), ("PyPI", "fixture", "1.2.3"))
        raw = advisory(
            aliases=["CVE-2026-1234", "CVE-2026-1234", "OSV-TEST-1"],
            details="ignored fixture payload",
            references=[{"type": "WEB", "url": "https://example.invalid/ignore-me"}],
        )
        report = match_advisories(packages, [raw])
        self.assertEqual(report["packages_checked"], 2)
        self.assertEqual(report["advisories_checked"], 1)
        self.assertEqual(report["matches"], [{
            "ecosystem": "npm", "name": "fixture", "version": "1.2.3",
            "advisory_id": "OSV-TEST-1", "aliases": ["CVE-2026-1234"],
        }])
        self.assertEqual(report["coverage_gaps"], [])
        self.assertNotIn("ignore", json.dumps(report))

    def test_version_name_and_ecosystem_suffix_are_literal(self):
        packages = inventory(
            ("Debian:12", "fixture", "1.2"),
            ("Debian:11", "fixture", "1.2.0"),
            ("Debian:12", "Fixture", "1.2.0"),
        )
        raw = advisory(affected=[entry("Debian:12", "fixture", ("1.2.0",))])
        self.assertEqual(match_advisories(packages, [raw])["matches"], [])

    def test_pypi_project_names_are_validated_and_normalized_on_both_sides(self):
        packages = inventory(
            ("PyPI", "Friendly_Bard", "1.2.3"),
            ("PyPI", "friendly-bard", "1.2.3"),
            ("PyPI", "friendly-bard", "1.2.4"),
            ("PyPI", "Q", "1.2.3"),
            ("npm", "friendly_bard", "1.2.3"),
        )
        raw = advisory(affected=[entry("PyPI", "FrIeNdLy-._.-bArD"), entry("PyPI", "q"), entry("npm", "friendly-bard")])
        report = match_advisories(packages, [raw])
        self.assertEqual(report["packages_checked"], 4)
        self.assertEqual([(row["ecosystem"], row["name"], row["version"]) for row in report["matches"]],
                         [("PyPI", "friendly-bard", "1.2.3"), ("PyPI", "q", "1.2.3")])
        self.assertEqual(report["coverage_gaps"], [])

        wildcard = advisory(affected=[entry("PyPI", "*")])
        self.assertEqual(match_advisories(packages, [wildcard])["matches"], report["matches"])

    def test_invalid_pypi_project_names_are_rejected_without_echoing_them(self):
        valid = inventory(("PyPI", "fixture", "1.2.3"))
        for name in (".hidden", "trailing_", "a/b", "a b", "ſpecial"):
            with self.subTest(name=name):
                with self.assertRaises(AdvisoryDataError) as malformed_inventory:
                    match_advisories(inventory(("PyPI", name, "1.2.3")), [])
                with self.assertRaises(AdvisoryDataError) as malformed_advisory:
                    match_advisories(valid, [advisory(affected=[entry("PyPI", name)])])
                self.assertNotIn(name, str(malformed_inventory.exception))
                self.assertNotIn(name, str(malformed_advisory.exception))

    def test_exact_match_and_range_gaps_can_coexist(self):
        packages = inventory(("npm", "fixture", "1.2.3"), ("npm", "fixture", "1.2.4"))
        raw = advisory(affected=[
            semver_entry({"introduced": "0"}, {"fixed": "1.2.4"}, versions=("1.2.3",)),
            entry(versions=(), kinds=("ECOSYSTEM",)),
        ])
        report = match_advisories(packages, [raw])
        self.assertEqual([item["version"] for item in report["matches"]], ["1.2.3"])
        self.assertEqual([gap["version"] for gap in report["coverage_gaps"]], ["1.2.3", "1.2.4"])
        for gap in report["coverage_gaps"]:
            self.assertEqual(gap["reason"], "unsupported_version_range")
            self.assertEqual(gap["range_types"], ["ECOSYSTEM"])

    def test_semver_sentinel_and_exclusive_fixed(self):
        report = range_report(
            [{"introduced": "0"}, {"fixed": "1.2.11"}],
            "0.0.0-alpha.1", "0.0.0", "1.2.9", "1.2.11", "1.2.11+rebuilt", "1.2.12",
        )
        self.assertEqual([row["version"] for row in report["matches"]],
                         ["0.0.0", "0.0.0-alpha.1", "1.2.9"])
        self.assertEqual(report["coverage_gaps"], [])
        literal_zero = range_report([{"introduced": "0.0.0"}], "0.0.0-alpha.1", "0.0.0")
        self.assertEqual([row["version"] for row in literal_zero["matches"]], ["0.0.0"])

    def test_semver_uses_prerelease_precedence_and_ignores_build(self):
        report = range_report(
            [{"introduced": "1.0.0-beta.2+rev1"}, {"fixed": "1.0.0-rc.1+rev2"}],
            "1.0.0-beta", "1.0.0-beta.1", "1.0.0-beta.2+client", "1.0.0-beta.11",
            "1.0.0-beta.label", "1.0.0-rc.1", "1.0.0",
        )
        self.assertEqual([row["version"] for row in report["matches"]],
                         ["1.0.0-beta.11", "1.0.0-beta.2+client", "1.0.0-beta.label"])
        self.assertEqual(report["coverage_gaps"], [])

    def test_semver_last_affected_is_inclusive_even_at_same_precedence(self):
        report = range_report(
            [{"introduced": "2.0.0+original"}, {"last_affected": "2.0.0+second"}],
            "2.0.0-rc.1", "2.0.0", "2.0.0+rebuild", "2.0.1",
        )
        self.assertEqual([row["version"] for row in report["matches"]], ["2.0.0", "2.0.0+rebuild"])
        self.assertEqual(report["coverage_gaps"], [])

    def test_multiple_semver_intervals_sort_events_by_precedence(self):
        timeline = [{"fixed": "3.2.5"}, {"introduced": "1.0.0"},
                    {"introduced": "3.0.0"}, {"fixed": "1.0.2"}]
        report = range_report(timeline, "1.0.0", "1.0.1", "1.0.2", "2.0.0",
                              "3.0.0", "3.2.4", "3.2.5")
        self.assertEqual([row["version"] for row in report["matches"]],
                         ["1.0.0", "1.0.1", "3.0.0", "3.2.4"])

    def test_semver_limits_are_exclusive_and_alternatives(self):
        timeline = [{"introduced": "1.0.0"}, {"limit": "1.8.0"}, {"limit": "2.0.0"}]
        report = range_report(timeline, "1.7.9", "1.8.0", "1.9.9", "2.0.0", "2.1.0")
        self.assertEqual([row["version"] for row in report["matches"]],
                         ["1.7.9", "1.8.0", "1.9.9"])
        report = range_report([*timeline, {"limit": "*"}], "2.0.0", "2.1.0")
        self.assertEqual([row["version"] for row in report["matches"]], ["2.0.0", "2.1.0"])

    def test_semver_invalid_inventory_version_is_a_gap(self):
        report = range_report([{"introduced": "0"}], "1.2", "v1.2.3", "1.2.3-00", "1.2.3+00")
        self.assertEqual([row["version"] for row in report["matches"]], ["1.2.3+00"])
        self.assertEqual([row["version"] for row in report["coverage_gaps"]],
                         ["1.2", "1.2.3-00", "v1.2.3"])
        self.assertTrue(all(gap["reason"] == "unsupported_semver_inventory"
                            for gap in report["coverage_gaps"]))

    def test_malformed_semver_range_produces_a_gap(self):
        bad_timelines = [
            [{"introduced": "0", "fixed": "1.2.3"}],
            [{"introduced": "01.2.3"}],
            [{"introduced": "v1.2.3"}],
            [{"introduced": "0"}, {"limit": "1.*"}],
            [{"introduced": "0"}, {"last_affected": "1.2.3"}, {"fixed": "2.0.0"}],
            [{"introduced": "1.2.3+run1"}, {"fixed": "1.2.3+run2"}],
            [{"fixed": "2.0.0"}],
            [{"introduced": "0"}, {"unknown": "2.0.0"}],
        ]
        for timeline in bad_timelines:
            with self.subTest(timeline=timeline):
                report = range_report(timeline, "1.2.3")
                self.assertEqual(report["matches"], [])
                self.assertEqual(report["coverage_gaps"][0]["reason"], "invalid_semver_range")

    def test_malformed_semver_does_not_hide_exact_or_valid_range_hits(self):
        packages = inventory(("npm", "fixture", "1.0.0"), ("npm", "fixture", "2.0.0"))
        raw = advisory(affected=[
            semver_entry({"introduced": "malformed"}, versions=("1.0.0",)),
            semver_entry({"introduced": "2.0.0"}, {"fixed": "3.0.0"}),
        ])
        report = match_advisories(packages, [raw])
        self.assertEqual([row["version"] for row in report["matches"]], ["1.0.0", "2.0.0"])
        self.assertEqual([row["reason"] for row in report["coverage_gaps"]], ["invalid_semver_range"] * 2)

    def test_git_and_ecosystem_ranges_remain_unsupported(self):
        packages = inventory(("npm", "fixture", "1.2.3"))
        raw = advisory(affected=[entry(versions=(), kinds=("GIT", "ECOSYSTEM"))])
        report = match_advisories(packages, [raw])
        self.assertEqual(report["matches"], [])
        self.assertEqual(report["coverage_gaps"][0]["range_types"], ["ECOSYSTEM", "GIT"])
        self.assertEqual(report["coverage_gaps"][0]["reason"], "unsupported_version_range")

    @unittest.skipUnless(python_versions.available(), "optional packaging library unavailable")
    def test_pypi_uses_dev_prerelease_post_and_release_padding_order(self):
        report = pypi_report(
            [{"introduced": "1.0rc1"}, {"fixed": "1.0.0.post1"}],
            "1.0.dev1", "1.0b1", "1.0rc1.dev1", "1.0rc1",
            "1.0", "1.0+vendor", "1.0.post1.dev1", "1.0.post1", "1.0.1",
        )
        self.assertEqual([row["version"] for row in report["matches"]],
                         ["1.0", "1.0+vendor", "1.0.post1.dev1", "1.0rc1"])
        self.assertEqual(report["coverage_gaps"], [])

    @unittest.skipUnless(python_versions.available(), "optional packaging library unavailable")
    def test_pypi_epoch_and_inclusive_local_version_boundary(self):
        report = pypi_report(
            [{"introduced": "1!1.0+vendor.2"}, {"last_affected": "1!1.0.0+vendor.10"}],
            "9.0.0", "1!1.0", "1!1.0+vendor.1", "1!1.0+vendor.2",
            "1!1.0+vendor.9", "1!1.0.0+vendor.10", "1!1.0+vendor.11", "2!1",
        )
        self.assertEqual([row["version"] for row in report["matches"]],
                         ["1!1.0+vendor.2", "1!1.0+vendor.9", "1!1.0.0+vendor.10"])

    @unittest.skipUnless(python_versions.available(), "optional packaging library unavailable")
    def test_pypi_handles_sentinel_separate_intervals_and_limits(self):
        report = pypi_report([
            {"fixed": "1!3.0"}, {"introduced": "2.0"}, {"introduced": "0"},
            {"fixed": "1.0.0"}, {"limit": "1.1"}, {"limit": "2.5.0"},
        ], "0.dev1", "0", "1.0", "1.9", "2", "2.5", "2.6")
        self.assertEqual([row["version"] for row in report["matches"]], ["0", "0.dev1", "2"])
        report = pypi_report([{"introduced": "0"}, {"limit": "1.1"}, {"limit": "*"}], "2.0")
        self.assertEqual([row["version"] for row in report["matches"]], ["2.0"])

    @unittest.skipUnless(python_versions.available(), "optional packaging library unavailable")
    def test_pypi_does_not_guess_legacy_versions_or_malformed_timelines(self):
        for timeline in (
            [{"introduced": "1.2-legacy"}],
            [{"introduced": "0", "fixed": "1.0"}],
            [{"introduced": "0"}, {"fixed": "1.0"}, {"last_affected": "1.1"}],
            [{"introduced": "1.0"}, {"fixed": "1.0.0"}],
            [{"fixed": "1.0"}],
        ):
            with self.subTest(timeline=timeline):
                report = pypi_report(timeline, "1.2")
                self.assertEqual(report["matches"], [])
                self.assertEqual(report["coverage_gaps"][0]["reason"], "invalid_pypi_range")

        report = pypi_report([{"introduced": "0"}], "1.2-legacy", "１.２", "1.2")
        self.assertEqual([row["version"] for row in report["matches"]], ["1.2"])
        self.assertEqual({gap["version"]: gap["reason"] for gap in report["coverage_gaps"]},
                         {"1.2-legacy": "unsupported_pypi_inventory",
                          "１.２": "unsupported_pypi_inventory"})

    def test_missing_optional_parser_reports_gap_without_hiding_exact_match(self):
        packages = inventory(("PyPI", "fixture", "1.2"), ("npm", "fixture", "1.2"))
        raw = advisory(affected=[
            pypi_entry({"introduced": "0"}, versions=("1.2",)),
            entry(ecosystem="npm", versions=(), kinds=("ECOSYSTEM",)),
        ])
        with patch.object(python_versions, "_load_backend", return_value=None):
            report = match_advisories(packages, [raw])
        self.assertEqual([row["ecosystem"] for row in report["matches"]], ["PyPI"])
        self.assertEqual({gap["ecosystem"]: gap["reason"] for gap in report["coverage_gaps"]},
                         {"PyPI": "pypi_version_parser_unavailable",
                          "npm": "unsupported_version_range"})

    def test_range_only_advisory_for_uninstalled_package_is_not_a_gap(self):
        packages = inventory(("npm", "unrelated", "1.2.3"))
        raw = advisory(affected=[entry(versions=(), kinds=("ECOSYSTEM",))])
        self.assertEqual(match_advisories(packages, [raw])["coverage_gaps"], [])

    def test_wildcard_advisory_scopes_to_exact_ecosystem(self):
        packages = inventory(
            ("Debian:12", "fixture", "1.2.3"),
            ("Debian:12", "other", "1.2.3"),
            ("Debian:11", "fixture", "1.2.3"),
        )
        raw = advisory(affected=[entry("Debian:12", "*")])
        self.assertEqual(
            [row["name"] for row in match_advisories(packages, [raw])["matches"]],
            ["fixture", "other"],
        )

    def test_repeated_packages_matches_and_advisories_are_deduplicated(self):
        package = ("npm", "fixture", "1.2.3")
        raw = advisory(affected=[entry(versions=("1.2.3", "1.2.3")), entry()])
        report = match_advisories(inventory(package, package), [raw, raw])
        self.assertEqual(report["packages_checked"], 1)
        self.assertEqual(report["advisories_checked"], 1)
        self.assertEqual(len(report["matches"]), 1)

    def test_latest_revision_uses_sub_microsecond_order(self):
        packages = inventory(("npm", "fixture", "1.2.3"))
        stale = advisory(modified="2026-01-02T03:04:05.00000010Z")
        revision = advisory(modified="2026-01-02T03:04:05.00000020Z",
                            affected=[entry(versions=("1.2.4",))])
        for feed in ([stale, revision], [revision, stale]):
            self.assertEqual(match_advisories(packages, feed)["matches"], [])

    def test_conflicting_latest_revisions_are_rejected(self):
        packages = inventory(("npm", "fixture", "1.2.3"))
        revision = advisory(affected=[entry(versions=("1.2.4",))])
        with self.assertRaises(AdvisoryDataError):
            match_advisories(packages, [revision, advisory()])

    def test_withdrawal_supersedes_stale_record(self):
        packages = inventory(("npm", "fixture", "1.2.3"))
        withdrawn = advisory(modified="2026-02-02T03:04:05Z",
                             withdrawn="2026-02-02T03:04:05Z", affected=[])
        for feed in ([advisory(), withdrawn], [withdrawn, advisory()]):
            report = match_advisories(packages, feed)
            self.assertEqual(report["matches"], [])
            self.assertEqual(report["advisories_checked"], 0)
            self.assertEqual(report["advisories_withdrawn"], 1)

    def test_missing_package_and_version_fields_are_reported(self):
        packages = inventory(("npm", "fixture", "1.2.3"))
        raw = [
            advisory("OSV-TEST-1", affected=[entry(versions=()), {"versions": ["1.2.3"]}]),
            {"id": "OSV-TEST-2", "modified": _STAMP, "affected": None, "aliases": None},
        ]
        report = match_advisories(packages, raw)
        self.assertEqual({gap["reason"] for gap in report["coverage_gaps"]},
                         {"missing_package_identifier", "no_version_data", "no_affected_entries"})
        self.assertEqual(report["matches"], [])

    def test_git_inventory_does_not_match_an_ambiguous_tag(self):
        packages = inventory(("GIT", "fixture", "1.2.3"))
        raw = advisory(affected=[entry("GIT")])
        report = match_advisories(packages, [raw])
        self.assertEqual(report["matches"], [])
        self.assertEqual(report["coverage_gaps"][0]["reason"], "unsupported_git_inventory")

    def test_malformed_fields_raise_without_echoing_values(self):
        packages = inventory(("npm", "fixture", "1.2.3"))
        malformed = [
            ({}, []),
            (inventory(("npm", "fixture", "secret\nvalue")), []),
            (inventory(("npm", "fixture", "*")), []),
            (packages, {}),
            (packages, [{"id": "OSV-TEST-1"}]),
            (packages, [advisory("invalid\nidentifier")]),
            (packages, [advisory(modified="2026-02-30T00:00:00Z")]),
            (packages, [advisory(schema_version="2.0.0")]),
            (packages, [advisory(affected=[{"package": {"name": "fixture"}}])]),
            (packages, [advisory(affected=[{"versions": "1.2.3"}])]),
            (packages, [advisory(affected=[{"ranges": [{"type": "SEMVER", "events": []}]}])]),
        ]
        for test_packages, raw in malformed:
            with self.subTest(test_packages=test_packages, raw=raw):
                with self.assertRaises(AdvisoryDataError) as raised:
                    match_advisories(test_packages, raw)
                self.assertNotIn("secret", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
