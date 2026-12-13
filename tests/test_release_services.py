"""CLI coverage for static deployment checks. No database or host is contacted."""

import unittest

from release_fixtures import check_pair, scan_text


class ServiceConfigTests(unittest.TestCase):
    def test_paired_datastore_and_monitoring_cases(self):
        for suffix, name, bad, good, missing in [
            ("POSTGRES-REMOTE-TRUST", "pg_hba.conf", "host all all 192.0.2.0/24 trust",
             "hostssl all all 192.0.2.0/24 scram-sha-256", "host all all 192.0.2.0/24"),
            ("POSTGRES-PASSWORD-WITHOUT-TLS", "pg_hba.conf", "hostnossl all team ::/0 password",
             "hostssl all team ::/0 scram-sha-256", "hostnossl all team"),
            ("REDIS-WILDCARD-UNPROTECTED", "redis.conf", "bind 0.0.0.0 -::\nprotected-mode no",
             "bind 127.0.0.1\nprotected-mode yes", "bind 0.0.0.0\nprotected-mode"),
            ("REDIS-CLIENT-CERT-OPTIONAL", "redis.conf", "tls-port 6379\ntls-auth-clients optional",
             "tls-port 6379\ntls-auth-clients yes", "tls-port 6379\ntls-auth-clients"),
            ("GRAFANA-ANONYMOUS-WRITE", "grafana.ini", "[auth.anonymous]\nenabled=true\norg_role=Editor",
             "[auth.anonymous]\nenabled=true\norg_role=Viewer", "[auth.anonymous"),
            ("GRAFANA-SIGNUP-ADMIN", "grafana.ini", "[users]\nallow_sign_up=true\nauto_assign_org_role=Admin",
             "[users]\nallow_sign_up=false\nauto_assign_org_role=Viewer", "[users"),
            ("GRAFANA-HTML-SANITIZER-OFF", "grafana.ini", "[panels]\ndisable_sanitize_html = true",
             "[panels]\ndisable_sanitize_html = false", "[panels"),
            ("ELASTIC-SECURITY-OFF", "elasticsearch.yml", "xpack.security.enabled: false",
             "xpack:\n  security:\n    enabled: true", "xpack.security.enabled:"),
        ]:
            check_pair(self, "CFG-" + suffix, name, bad, good, missing=missing)

    def test_server_specific_exclusions(self):
        for path, text in [
            ("pg_hba.conf", "local all all trust\nhost all all 127.0.0.1/32 trust\nhost all all ::1/128 trust"),
            ("pg_hba.conf", "hostssl all all all password\nhostgssenc all all all password"),
            ("redis.conf", "bind 0.0.0.0\nprotected-mode no\nport 0\ntls-auth-clients no"),
            ("redis.conf", "bind 0.0.0.0\nprotected-mode no\nprotected-mode yes"),
            ("grafana.ini", "[auth.anonymous]\nenabled=false\norg_role=Admin\n[other]\ndisable_sanitize_html=true"),
            ("grafana.ini", "[users]\nallow_sign_up=true\nauto_assign_org=false\nauto_assign_org_role=Admin"),
            ("elasticsearch.yml", "other:\n  xpack.security.enabled: false"),
            ("defaults.ini", "[panels]\ndisable_sanitize_html=true"),
        ]:
            with self.subTest(path=path):
                code, report = scan_text(path, text)
                self.assertEqual((code, report["findings"]), (0, []))

    def test_pg_netmask_and_quoted_user(self):
        result = scan_text("pg_hba.conf", '# comment\nhost all "app name" 192.0.2.0 255.255.255.0 trust')[1]
        item, = result["findings"]
        self.assertEqual((item["line"], item["rule"]), (2, "CFG-POSTGRES-REMOTE-TRUST"))
        self.assertNotIn("app name", str(result))

    def test_pg_continuation_retains_logical_start_and_quotes(self):
        text = '# comment\nhost all "app name", other \\\n  0.0.0.0/0 trust\n'
        code, report = scan_text("pg_hba.conf", text)
        item, = report["findings"]
        self.assertEqual((code, item["line"], item["rule"]), (1, 2, "CFG-POSTGRES-REMOTE-TRUST"))
        self.assertEqual(report["input_gaps"], [])
        for excluded in ('host all all "all" trust', '# continued comment \\\nhost all all all trust'):
            with self.subTest(excluded=excluded):
                code, report = scan_text("pg_hba.conf", excluded)
                self.assertEqual((code, report["findings"], report["input_gaps"]), (0, [], []))

    def test_pg_continuation_can_join_a_token(self):
        check_pair(self, "CFG-POSTGRES-REMOTE-TRUST", "pg_hba.conf",
                   "host all all all trus\\\nt\n", 'host all all "al\\\nl" trust\n',
                   line=1, missing="host all all all \\\n")

    def test_elastic_opaque_security_ancestors_are_incomplete(self):
        for text, line in (
            ("xpack: { security: { enabled: false } }", 1),
            ("xpack.security: {enabled: false}", 1),
            ("# flow document\n{xpack: {security: {enabled: false}}}", 2),
            ("--- {xpack.security.enabled: false}", 1),
        ):
            with self.subTest(text=text):
                code, report = scan_text("elasticsearch.yml", text)
                self.assertEqual((code, report["findings"]), (2, []))
                self.assertEqual([(item["line"], item["rule"]) for item in report["input_gaps"]],
                                 [(line, "SCAN.INPUT.INCOMPLETE")])
