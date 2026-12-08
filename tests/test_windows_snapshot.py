"""Synthetic offline Windows Firewall and Defender status fixtures."""

import copy
import unittest

from aidefender.windows_snapshot import check_windows_snapshot


_FULL = {
    "firewall": {"policy_store": "ActiveStore", "profiles": [
        {"Name": label, "Enabled": True, "DefaultInboundAction": "Block"}
        for label in ("Domain", "Private", "Public")
    ]},
    "defender": {"AMRunningMode": "Normal", "AMServiceEnabled": True, "AntivirusEnabled": True,
                 "RealTimeProtectionEnabled": True},
}


def compact(data):
    return [(finding.rule, finding.severity, finding.line) for finding in check_windows_snapshot(data)]


class WindowsSnapshotChecks(unittest.TestCase):
    def setUp(self):
        self.data = copy.deepcopy(_FULL)

    def test_synthetic_restricted_capture(self):
        self.assertEqual(check_windows_snapshot(self.data), [])

    def test_effective_firewall_reports_disabled_and_allow_only_when_enabled(self):
        profiles = self.data["firewall"]["profiles"]
        profiles[1].update(Enabled="False", DefaultInboundAction="Allow")
        profiles[2].update(Enabled="True", DefaultInboundAction="allow")
        self.assertEqual(compact(self.data), [
            ("WINDOWS-FIREWALL-DISABLED", "high", 2),
            ("WINDOWS-FIREWALL-INBOUND-ALLOW", "high", 3),
        ])

    def test_non_active_policy_store_cannot_establish_effective_firewall(self):
        firewall = self.data["firewall"]
        firewall["policy_store"] = "PersistentStore"
        firewall["profiles"][0]["Enabled"] = False
        self.assertEqual(compact(self.data), [("WINDOWS-SNAPSHOT-INCOMPLETE", "medium", 1)])

    def test_notconfigured_and_enum_numbers_are_unknown_even_in_active_store(self):
        profiles = self.data["firewall"]["profiles"]
        profiles[0]["Enabled"] = "NotConfigured"
        profiles[1]["Enabled"] = 0
        profiles[2]["DefaultInboundAction"] = "NotConfigured"
        self.assertEqual(compact(self.data), [("WINDOWS-SNAPSHOT-INCOMPLETE", "medium", 1)])

    def test_explicit_active_defender_flags_are_authoritative(self):
        self.data["defender"].update(AMServiceEnabled=False, AntivirusEnabled=False, RealTimeProtectionEnabled=False)
        self.assertEqual(compact(self.data), [
            ("WINDOWS-DEFENDER-SERVICE-OFF", "high", 1),
            ("WINDOWS-DEFENDER-AV-OFF", "high", 1),
            ("WINDOWS-DEFENDER-REALTIME-OFF", "high", 1),
        ])

    def test_passive_side_by_side_and_edr_modes_do_not_infer_disabled_primary_av(self):
        for mode in ("Passive Mode", "SxS Passive Mode", "EDR Block Mode"):
            with self.subTest(mode=mode):
                self.data["defender"].update(AMRunningMode=mode, AMServiceEnabled=False,
                                             AntivirusEnabled=False, RealTimeProtectionEnabled=False)
                self.assertEqual(compact(self.data), [("WINDOWS-DEFENDER-OTHER-MODE", "low", 1),
                                                      ("WINDOWS-SNAPSHOT-INCOMPLETE", "medium", 1)])

    def test_defender_strings_unknown_mode_and_missing_profiles_are_gaps(self):
        self.data["defender"]["RealTimeProtectionEnabled"] = "False"
        self.assertEqual(compact(self.data), [("WINDOWS-SNAPSHOT-INCOMPLETE", "medium", 1)])
        self.data["defender"]["AMRunningMode"] = "synthetic-private-host-marker"
        self.data["firewall"]["profiles"].pop()
        finding, = check_windows_snapshot(self.data)
        self.assertEqual(finding.rule, "WINDOWS-SNAPSHOT-INCOMPLETE")
        self.assertNotIn("synthetic-private-host-marker", repr(finding))

    def test_known_bad_state_is_kept_with_coverage_gap_and_identifiers_are_redacted(self):
        profile = self.data["firewall"]["profiles"][0]
        profile.update(Enabled=False, HostInstance="synthetic-host-identifier")
        self.data["defender"] = None
        self.data["ComputerName"] = "synthetic-host-identifier"
        findings = check_windows_snapshot(self.data)
        self.assertEqual([item.rule for item in findings], ["WINDOWS-FIREWALL-DISABLED", "WINDOWS-SNAPSHOT-INCOMPLETE"])
        self.assertTrue(all(item.path == "windows-snapshot" for item in findings))
        self.assertNotIn("synthetic-host-identifier", repr(findings))

    def test_invalid_shapes_and_duplicate_known_profiles(self):
        duplicate = copy.deepcopy(self.data)
        duplicate["firewall"]["profiles"].append({"Name": "DOMAIN", "Enabled": True})
        for data in (None, {"firewall": "sensitive-fixture"}, {"defender": []}, duplicate,
                     {"firewall": {"policy_store": "ActiveStore", "profiles": ["sensitive-fixture"]}}):
            with self.assertRaises(ValueError) as error:
                check_windows_snapshot(data)
            self.assertNotIn("sensitive-fixture", str(error.exception))


if __name__ == "__main__":
    unittest.main()
