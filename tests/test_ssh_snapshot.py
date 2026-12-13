"""Synthetic, resolved OpenSSH settings; no daemon is invoked."""

import unittest

from aidefender.ssh_contexts import check_ssh_contexts, context_digests
from aidefender.ssh_snapshot import check_ssh_snapshot


_BASE = {
    "permitrootlogin": "no", "passwordauthentication": "no", "permitemptypasswords": "no",
    "authenticationmethods": "publickey", "strictmodes": "yes", "permituserenvironment": "no",
    "disableforwarding": "yes", "gatewayports": "no", "allowtcpforwarding": "no", "permitlisten": "none",
    "kexalgorithms": "curve25519-sha256", "ciphers": "chacha20-poly1305@openssh.com",
    "macs": "hmac-sha2-256-etm@openssh.com", "hostkeyalgorithms": "ssh-ed25519,rsa-sha2-256",
    "pubkeyacceptedalgorithms": "ssh-ed25519,rsa-sha2-512",
}


def snapshot(**values):
    return "\n".join(f"{key} {value}" for key, value in {**_BASE, **values}.items() if value is not None)


def rules(text):
    return [(finding.rule, finding.severity, finding.line) for finding in check_ssh_snapshot(text)]


class OpenSSHSnapshotChecks(unittest.TestCase):
    def test_complete_restricted_synthetic_configuration(self):
        self.assertEqual(check_ssh_snapshot(snapshot()), [])

    def test_root_restricted_modes_are_not_unconditional_root_policy(self):
        for root in ("prohibit-password", "without-password", "forced-commands-only"):
            self.assertEqual(check_ssh_snapshot(snapshot(permitrootlogin=root)), [])
        self.assertEqual(rules(snapshot(permitrootlogin="yes")), [("SSH-SNAPSHOT-ROOT-LOGIN", "high", 1)])

    def test_quiet_auth_logging_reports_effective_value_on_both_platforms(self):
        for platform in (None, "unix", "windows"):
            with self.subTest(platform=platform):
                settings = snapshot(loglevel="QUIET", kbdinteractiveauthentication="no")
                findings = check_ssh_snapshot(settings, platform=platform)
                self.assertEqual([(item.rule, item.severity, item.line) for item in findings],
                                 [("SSH-SNAPSHOT-AUTH-LOGGING-OFF", "medium", 16)])

    def test_log_level_default_legacy_and_invalid_values(self):
        for value in (None, "info", "VERBOSE", "debug2", "ERROR"):
            with self.subTest(value=value):
                self.assertEqual(rules(snapshot(loglevel=value)), [])
        self.assertEqual(rules(snapshot(loglevel="unknown")), [("SSH-SNAPSHOT-INCOMPLETE", "medium", 1)])
        with self.assertRaises(ValueError):
            check_ssh_snapshot(snapshot(loglevel="INFO") + "\nLogLevel QUIET")

    def test_password_alternatives_and_required_second_method(self):
        for methods in ("any", "password", "publickey password", "publickey,password password"):
            self.assertEqual(rules(snapshot(passwordauthentication="yes", authenticationmethods=methods)),
                             [("SSH-SNAPSHOT-PASSWORD-ONLY", "medium", 2)])
        for methods in ("publickey,password", "publickey,keyboard-interactive:pam", "keyboard-interactive:pam publickey"):
            self.assertEqual(rules(snapshot(passwordauthentication="yes", authenticationmethods=methods)), [])

    def test_empty_password_risk_distinguishes_standalone_from_partial(self):
        active = {"passwordauthentication": "yes", "permitemptypasswords": "yes"}
        self.assertEqual(rules(snapshot(authenticationmethods="any", **active)), [
            ("SSH-SNAPSHOT-PASSWORD-ONLY", "medium", 2), ("SSH-SNAPSHOT-EMPTY-PASSWORD", "high", 3),
        ])
        self.assertEqual(rules(snapshot(authenticationmethods="publickey,password", **active)),
                         [("SSH-SNAPSHOT-EMPTY-PASSWORD-FACTOR", "medium", 3)])
        self.assertEqual(rules(snapshot(authenticationmethods="none", **active)),
                         [("SSH-SNAPSHOT-EMPTY-PASSWORD", "high", 3)])
        self.assertEqual(check_ssh_snapshot(snapshot(permitemptypasswords="yes", authenticationmethods="any")), [])

    def test_restrictive_session_options_are_independent(self):
        self.assertEqual(rules(snapshot(strictmodes="no", permituserenvironment="*")), [
            ("SSH-SNAPSHOT-STRICT-MODES-OFF", "medium", 5), ("SSH-SNAPSHOT-USER-ENVIRONMENT", "medium", 6),
        ])
        self.assertFalse(rules(snapshot(permituserenvironment="LANG,LC_*")))

    def test_remote_forwarding_requires_all_relevant_settings(self):
        enabled = {"disableforwarding": "no", "gatewayports": "clientspecified", "allowtcpforwarding": "remote",
                   "permitlisten": "any", "x11forwarding": "no", "x11uselocalhost": "yes"}
        self.assertEqual(rules(snapshot(**enabled)), [("SSH-SNAPSHOT-REMOTE-FORWARD", "medium", 8)])
        for key, value in (("disableforwarding", "yes"), ("gatewayports", "no"), ("allowtcpforwarding", "local"),
                           ("permitlisten", "none"), ("permitlisten", "localhost:8443")):
            self.assertFalse(rules(snapshot(**{**enabled, key: value})))

    def test_legacy_algorithms_are_separate_and_no_names_or_values_appear(self):
        marker = "synthetic-private-fixture"
        text = snapshot(kexalgorithms="diffie-hellman-group1-sha1", ciphers="aes128-ctr,3des-cbc",
                        macs="hmac-md5", hostkeyalgorithms="rsa-sha2-256,ssh-rsa",
                        pubkeyacceptedalgorithms="ssh-ed25519,ssh-dss")
        text += f"\nAllowUsers {marker}\nHostKey {marker}\nHostKey {marker}-other"
        findings = check_ssh_snapshot(text)
        self.assertEqual([(item.rule, item.line) for item in findings], [
            ("SSH-SNAPSHOT-LEGACY-KEX", 11), ("SSH-SNAPSHOT-LEGACY-CIPHER", 12),
            ("SSH-SNAPSHOT-LEGACY-MAC", 13), ("SSH-SNAPSHOT-LEGACY-HOST-SIGNATURE", 14),
            ("SSH-SNAPSHOT-LEGACY-USER-SIGNATURE", 15),
        ])
        self.assertTrue(all(item.path == "ssh-snapshot" for item in findings))
        for private in (marker, "ssh-rsa", "ssh-dss", "3des-cbc"):
            self.assertNotIn(private, repr(findings))

    def test_missing_and_unresolved_options_do_not_assert_a_default(self):
        for text in (
            "permitrootlogin no\n", snapshot(authenticationmethods=None, passwordauthentication="yes"),
            snapshot(kexalgorithms="+diffie-hellman-group1-sha1"), snapshot(strictmodes="unknown"),
        ):
            self.assertEqual(rules(text), [("SSH-SNAPSHOT-INCOMPLETE", "medium", 1)])

    def test_alias_uppercase_and_windows_line_endings(self):
        self.assertFalse(rules(snapshot().replace("pubkeyacceptedalgorithms", "PubkeyAcceptedKeyTypes").replace("\n", "\r\n")))

    def test_rejects_malformed_and_unresolved_raw_configuration_without_echoing(self):
        marker = "synthetic-private-fixture"
        inputs = ["", f"SomeOtherField {marker}", snapshot() + "\nPermitRootLogin yes",
                  f"Include {marker}\n{snapshot()}", f"Match User {marker}\n{snapshot()}",
                  f"permitrootlogin no\x00{marker}", "permitrootlogin " + "a" * 8192]
        for text in inputs:
            with self.assertRaises(ValueError) as error:
                check_ssh_snapshot(text)
            self.assertNotIn(marker, str(error.exception))

    def test_platform_contexts_account_for_keyboard_interactive_and_windows_inapplicability(self):
        text = snapshot(authenticationmethods="any", kbdinteractiveauthentication="yes")
        result = check_ssh_snapshot(text, platform="unix")
        self.assertEqual([finding.rule for finding in result], ["SSH-SNAPSHOT-KEYBOARD-INTERACTIVE-ONLY"])
        self.assertFalse(check_ssh_snapshot(text, platform="windows"))
        self.assertEqual([item.rule for item in check_ssh_snapshot(snapshot(), platform="unix")],
                         ["SSH-SNAPSHOT-INCOMPLETE"])

    def test_context_bundle_requires_all_exactly_once_and_binds_connection_arguments(self):
        base = {"id": "one", "user": "fixture", "host": "client.example.com", "addr": "192.0.2.10",
                "laddr": "2001:db8::1", "lport": 22}
        other = dict(base, id="two", addr="198.51.100.10")
        contexts = [base, other]
        required = context_digests(contexts, "windows")
        rows = [{"id": name, "digest": digest, "settings": snapshot()} for name, digest in required.items()]
        bundle = {"version": 1, "platform": "windows", "contexts": rows}
        self.assertEqual(check_ssh_contexts(bundle, contexts, "windows"), [])
        for data in (dict(bundle, contexts=rows[:1]), dict(bundle, contexts=[rows[0], rows[0]]),
                     dict(bundle, contexts=[rows[0], dict(rows[1], digest=rows[0]["digest"])]),
                     dict(bundle, platform="unix")):
            with self.assertRaises(ValueError):
                check_ssh_contexts(data, contexts, "windows")
        for inputs in ([base, dict(base, id="same")], [dict(base, addr="192.0.2.10,user=other")],
                       [dict(base, rdomain="not-available")]):
            with self.assertRaises(ValueError):
                context_digests(inputs, "windows")


if __name__ == "__main__":
    unittest.main()
