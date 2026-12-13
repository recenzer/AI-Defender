"""Check release-oriented Android manifests through the ordinary CLI."""

import unittest

from release_fixtures import check_pair, scan_text


FILE = "app/src/main/AndroidManifest.xml"


def manifest(flags, sdk=""):
    return ('<manifest xmlns:a="http://schemas.android.com/apk/res/android">' + sdk +
            '\n<application ' + flags + ' />\n</manifest>')


class AndroidConfigTests(unittest.TestCase):
    def test_release_flags(self):
        for suffix, attribute in [("DEBUGGABLE", "debuggable"), ("CLEARTEXT-TRAFFIC", "usesCleartextTraffic")]:
            check_pair(self, "CFG-ANDROID-" + suffix, FILE, manifest(f'a:{attribute}="true"'),
                       manifest(f'a:{attribute}="false"'), line=2, missing="<manifest>")

    def test_ignored_flags_and_namespace_scope(self):
        for name, data in [
            ("app/src/debug/AndroidManifest.xml", manifest('a:debuggable="true"')),
            (FILE, manifest('debuggable="true"')),
            (FILE, manifest('a:usesCleartextTraffic="true" a:networkSecurityConfig="@xml/secure"')),
            (FILE, manifest('a:usesCleartextTraffic="true"', '<uses-sdk a:targetSdkVersion="38"/>')),
            (FILE, "<manifest/>"),
        ]:
            with self.subTest(path=name, sample=data):
                code, report = scan_text(name, data)
                self.assertEqual((code, report["findings"]), (0, []))

    def test_unsupported_document_is_incomplete(self):
        code, report = scan_text(FILE, '<!DOCTYPE manifest><manifest/>')
        self.assertEqual((code, report["findings"]), (2, []))
        self.assertEqual(report["input_gaps"][0]["rule"], "SCAN.INPUT.INCOMPLETE")

    def test_indirect_security_attributes_are_incomplete(self):
        for flags in ('a:debuggable="${releaseDebuggable}"', 'a:usesCleartextTraffic="@bool/release_cleartext"'):
            with self.subTest(flags=flags):
                code, report = scan_text(FILE, manifest(flags))
                self.assertEqual((code, report["findings"]), (2, []))
                self.assertEqual([(item["line"], item["rule"]) for item in report["input_gaps"]],
                                 [(2, "SCAN.INPUT.INCOMPLETE")])

    def test_indirect_flag_keeps_the_literal_finding(self):
        flags = 'a:debuggable="true" a:usesCleartextTraffic="@bool/release_cleartext"'
        code, report = scan_text(FILE, manifest(flags))
        self.assertEqual(code, 2)
        self.assertEqual([item["rule"] for item in report["findings"]], ["CFG-ANDROID-DEBUGGABLE"])
        self.assertEqual([item["rule"] for item in report["input_gaps"]], ["SCAN.INPUT.INCOMPLETE"])
