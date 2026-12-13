"""Exercise Spring Boot settings checks without loading an application."""

import unittest

from aidefender.config import _yaml_documents
from aidefender.spring_config import scan_spring_config


EXPOSURE = "CFG-SPRING-ACTUATOR-HTTP-EXPOSURE"
VALUES = "CFG-SPRING-ACTUATOR-UNSANITIZED-VALUES"
INCLUDE = "management.endpoints.web.exposure.include"
EXCLUDE = "management.endpoints.web.exposure.exclude"
ENV_VALUES = "management.endpoint.env.show-values"
ERROR_TRACE = "CFG-SPRING-ERROR-STACKTRACE-EXPOSED"


def scan(text, path="src/main/resources/application.properties"):
    return scan_spring_config(path, text, lambda content: _yaml_documents(content, keep_opaque=True))


class SpringConfigChecks(unittest.TestCase):
    def test_explicit_error_stacktraces_across_property_names(self):
        for path, source, line in (
            ("application-prod.properties", "management.server.port=-1\nserver.error.include-stacktrace=ALWAYS\n", 2),
            ("application.yaml", "spring:\n  web:\n    error:\n      include-stacktrace: 'on-param'\n", 4),
            ("application-prod.properties", "spring.web.error.include-stacktrace=ON_PARAM\n", 1),
        ):
            with self.subTest(path=path, line=line):
                self.assertEqual([(item.rule, item.severity, item.line) for item in scan(source, path)],
                                 [(ERROR_TRACE, "high", line)])

    def test_error_stacktrace_controls(self):
        base = "server.error.include-stacktrace=always\n"
        for source in (
            "server.error.include-stacktrace=never\n",
            "server.error.include-stacktrace=${TRACE_MODE}\n",
            base + "server.error.include-stacktrace=never\n",
            base + "server.port=-1\nmanagement.server.port=0\n",
            base + "spring.main.web-application-type=none\n",
            "management.endpoint.error.include-stacktrace=always\n",
        ):
            with self.subTest(source=source):
                self.assertFalse(scan(source))

    def test_literal_exposure_and_original_values_are_separate(self):
        path = r"service\src\main\resources\application-prod.properties"
        findings = scan(f"""! Header comment
{INCLUDE}:health,heapdump,env,configprops
{ENV_VALUES} = ALWAYS
management.endpoint.configprops.show-values=never
""", path)
        self.assertEqual([(item.rule, item.severity, item.path, item.line) for item in findings], [
            (EXPOSURE, "medium", path, 2), (VALUES, "high", path, 3),
        ])
        self.assertIn("(configprops, env, heapdump)", findings[0].message)

    def test_yaml_mixes_block_lists_and_dotted_keys(self):
        findings = scan("""management:
  endpoints.web.exposure:
    include:
    - 'env'
    - configprops
    exclude: [ 'env' ] # Controls the effective HTTP inclusion.
  endpoint:
    env.show-values: always
    configprops:
      show-values: 'always'
""", "application.yml")
        self.assertEqual([(item.rule, item.line) for item in findings], [(EXPOSURE, 3), (VALUES, 10)])
        self.assertIn("(configprops)", findings[0].message)

    def test_yaml_flow_lists_and_yaml_clear_exclusion(self):
        findings = scan("""management.endpoints.web.exposure.include: [health, 'env', configprops,]
management.endpoints.web.exposure.exclude: []
management.endpoint.env.show-values: always
management.endpoint.configprops.show-values: always
""", "application.yaml")
        self.assertEqual([(item.rule, item.line) for item in findings], [(EXPOSURE, 1), (VALUES, 4), (VALUES, 3)])

    def test_properties_support_continuation_and_indexed_exclusion(self):
        findings = scan(f"{INCLUDE} = env,\\\r\n  configprops\r\n{EXCLUDE}[0]:env\r\n"
                        "management.endpoint.configprops.show-values always\r\n")
        self.assertEqual([(item.rule, item.line) for item in findings], [(EXPOSURE, 1), (VALUES, 4)])
        self.assertIn("(configprops)", findings[0].message)

    def test_effective_properties_duplicate_uses_last_value(self):
        self.assertFalse(scan(f"{INCLUDE}=env\n{INCLUDE}=health\n{ENV_VALUES}=always\n"))
        self.assertFalse(scan(f"{INCLUDE}=env\n{EXCLUDE}=\n{EXCLUDE}=env\n"))

    def test_disabled_http_and_endpoints(self):
        base = f"{INCLUDE}=env\n{ENV_VALUES}=always\n"
        for option in (
            f"{EXCLUDE}=*", "management.server.port=-1", "management.server.port=-2", "server.port=-1",
            "spring.main.web-application-type=none", "management.endpoints.access.max-permitted=none",
            "management.endpoints.access.default=none", "management.endpoints.enabled-by-default=false",
            "management.endpoint.env.access=none", "management.endpoint.env.enabled=false",
        ):
            with self.subTest(option=option):
                self.assertFalse(scan(base + option + "\n"))

    def test_per_endpoint_opt_in_overrides_disabled_by_default(self):
        base = f"{INCLUDE}=env,configprops\n{ENV_VALUES}=always\n"
        for default, per_endpoint in (
            ("management.endpoints.access.default=none", "management.endpoint.env.access=read-only"),
            ("management.endpoints.enabled-by-default=false", "management.endpoint.env.enabled=true"),
            ("management.endpoints.enabled-by-default=no", "management.endpoint.env.access=read-only"),
        ):
            with self.subTest(default=default, per_endpoint=per_endpoint):
                findings = scan(base + f"{default}\n{per_endpoint}\n")
                self.assertEqual([item.rule for item in findings], [EXPOSURE, VALUES])
                self.assertIn("(env)", findings[0].message)

    def test_separate_management_port_can_run_when_main_port_is_disabled(self):
        findings = scan(f"{INCLUDE}=env\nserver.port=-1\nmanagement.server.port=0\n")
        self.assertEqual([item.rule for item in findings], [EXPOSURE])

    def test_wildcard_exclusions_are_applied_before_checks(self):
        findings = scan(f"{INCLUDE}=*\n{EXCLUDE}=env,config-props\n{ENV_VALUES}=always\n")
        self.assertEqual([item.rule for item in findings], [EXPOSURE])
        self.assertIn("(heapdump, httpexchanges, httptrace, logfile, sessions)", findings[0].message)

    def test_benign_defaults_and_unrelated_paths(self):
        for text, path in (
            (f"{ENV_VALUES}=always\n", "application.yml"),
            (f"{ENV_VALUES}=always\n", "application.properties"),
            (f"{INCLUDE}=health,info\n", "application.properties"),
            ("management.endpoints.jmx.exposure.include=*", "application.properties"),
            (f"{INCLUDE}=env\n", "myapplication.properties"),
            (f"{INCLUDE}: env\n", "settings.yaml"),
        ):
            with self.subTest(path=path, text=text):
                self.assertFalse(scan(text, path))
        findings = scan(f"{INCLUDE}=env\n{ENV_VALUES}=when-authorized\n")
        self.assertEqual([item.rule for item in findings], [EXPOSURE])

    def test_yaml_ambiguous_management_settings_do_not_produce_findings(self):
        base = f"{INCLUDE}: env\n{ENV_VALUES}: always\n"
        for line in (
            f"{INCLUDE}: health", f"{EXCLUDE}: ${{EXCLUDED:env}}", f"{EXCLUDE}: *excluded",
            f"{EXCLUDE}: [env, ${{EXCLUDED}}]", f"{EXCLUDE}:\n- *excluded", f"{EXCLUDE}: |\n  env",
            f"{EXCLUDE}: {{ env: true }}", f'"{EXCLUDE}": [env]', "<<: *defaults",
            "management.server: {port: -1}", "management.server.port: ${MANAGEMENT_PORT}",
        ):
            with self.subTest(line=line):
                self.assertFalse(scan(base + line + "\n", "application.yaml"))

    def test_properties_ambiguous_and_conflicting_settings_do_not_produce_findings(self):
        base = f"{INCLUDE}=env\n{ENV_VALUES}=always\n"
        for options in (
            f"{EXCLUDE}=${{EXCLUDED}}", f"{EXCLUDE}[42]=env", f"{EXCLUDE}[]=env",
            f"{EXCLUDE}=health\n{EXCLUDE}[0]=env", "management.server.port=${MANAGEMENT_PORT}",
            "management.endpoint.env.access=read-only\nmanagement.endpoint.env.enabled=false",
        ):
            with self.subTest(options=options):
                self.assertFalse(scan(base + options + "\n"))

    def test_documents_and_profile_settings_are_not_combined(self):
        fixtures = (
            (f"{INCLUDE}=env\n#---\n{ENV_VALUES}=always\n", "application.properties"),
            (f"{INCLUDE}=env\n!---\n{ENV_VALUES}=always\n", "application.properties"),
            (f"{INCLUDE}: env\n---\n{ENV_VALUES}: always\n", "application.yml"),
        )
        for text, path in fixtures:
            with self.subTest(path=path, text=text):
                self.assertEqual([item.rule for item in scan(text, path)], [EXPOSURE])

    def test_yaml_block_content_stays_opaque(self):
        self.assertFalse(scan(f"fixture: |\n  {INCLUDE}: env\n  {ENV_VALUES}: always\n", "application.yml"))
        findings = scan(f"fixture: |\n  {EXCLUDE}: env\n{INCLUDE}: env\n", "application.yml")
        self.assertEqual([(item.rule, item.line) for item in findings], [(EXPOSURE, 3)])

    def test_input_limits(self):
        self.assertFalse(scan(f"{INCLUDE}=env\n" + "#" * (1024 * 1024)))
        self.assertFalse(scan(f"{INCLUDE}=env\n" + "#\n" * 8192))
        self.assertFalse(scan(f"{INCLUDE}: env\n" + " " * 129 + "another: value\n", "application.yaml"))


if __name__ == "__main__":
    unittest.main()
