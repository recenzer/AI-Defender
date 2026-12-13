"""Verify explicit ASP.NET Core deployment settings with offline YAML fixtures."""

import unittest

from aidefender.aspnet_config import scan_aspnet_compose, scan_aspnet_kubernetes
from aidefender.config import _yaml_documents, scan_config


_FORWARDED = "ASPNETCORE_FORWARDEDHEADERS_ENABLED"
_DOTNET_FORWARDED = "DOTNET_FORWARDEDHEADERS_ENABLED"
_LEGACY = "MICROSOFT_ASPNETCORE_HTTPOVERRIDES_IGNORE_UNKNOWN_PROXIES_WITHOUT_FOR"
_FORWARDED_RULE = "CFG-ASPNET-UNRESTRICTED-FORWARDED-HEADERS"
_LEGACY_RULE = "CFG-ASPNET-LEGACY-UNKNOWN-PROXIES"
_STARTUP_DETAILS_RULE = "CFG-ASPNET-PRODUCTION-STARTUP-DETAILS"
_JWT_METADATA_RULE = "CFG-ASPNET-HTTP-JWT-METADATA"
_JWT_REQUIRE_HTTPS = "Authentication__Schemes__Bearer__RequireHttpsMetadata"
_JWT_METADATA = "Authentication__Schemes__Bearer__MetadataAddress"
_JWT_AUTHORITY = "Authentication__Schemes__Bearer__Authority"
_CAPTURE_STARTUP = "ASPNETCORE_CAPTURESTARTUPERRORS"
_DETAILED_ERRORS = "ASPNETCORE_DETAILEDERRORS"
_COMPOSE_PATH = "compose.yaml"
_KUBE_PATH = "manifests/workload.yaml"


def _compose(text):
    entries, = _yaml_documents(text, keep_opaque=True)
    return scan_aspnet_compose(_COMPOSE_PATH, entries)


def _pod(text):
    entries, = _yaml_documents(text, keep_opaque=True)
    return scan_aspnet_kubernetes(_KUBE_PATH, entries, ("spec",))


def _locations(findings):
    return [(finding.rule, finding.severity, finding.path, finding.line) for finding in findings]


class AspnetConfigChecks(unittest.TestCase):
    def test_compose_mapping_and_sequence_literals(self):
        manifest = f"""services:
  app-map:
    environment:
      {_FORWARDED}: true # literal boolean normalizes to a string
      {_LEGACY}: 1
  app-list:
    environment:
      - '{_FORWARDED}=TrUe'
      - "{_LEGACY}=true"
"""
        self.assertEqual(_locations(_compose(manifest)), [
            (_FORWARDED_RULE, "high", _COMPOSE_PATH, 4),
            (_LEGACY_RULE, "medium", _COMPOSE_PATH, 5),
            (_FORWARDED_RULE, "high", _COMPOSE_PATH, 8),
            (_LEGACY_RULE, "medium", _COMPOSE_PATH, 9),
        ])

    def test_compose_disabled_and_non_environment_occurrences(self):
        manifest = f"""services:
  app:
    # {_FORWARDED}: true
    environment:
      {_FORWARDED}: "false"
      {_LEGACY}: 0
    command:
      - {_FORWARDED}=true
    build:
      args:
        {_FORWARDED}: true
  unresolved:
    environment:
      - {_FORWARDED}=${{SETTING:-true}}
      - {_LEGACY}
  literal-quotes:
    environment:
      - {_FORWARDED}="true"
  overridden:
    environment:
      - {_FORWARDED}=true
      - {_FORWARDED}=false
other:
  environment:
    {_FORWARDED}: true
"""
        self.assertFalse(_compose(manifest))

    def test_dotnet_host_alias_reports_only_the_enabled_literal(self):
        compose = f"""services:
  app:
    environment:
      {_FORWARDED}: "false"
      {_DOTNET_FORWARDED}: "true"
"""
        kube = f"""apiVersion: v1
kind: Pod
spec:
  containers:
  - name: app
    env:
    - name: {_DOTNET_FORWARDED}
      value: "true"
"""
        for scan, manifest, path, line in (
            (_compose, compose, _COMPOSE_PATH, 5),
            (_pod, kube, _KUBE_PATH, 8),
        ):
            with self.subTest(path=path):
                self.assertEqual(_locations(scan(manifest)), [(_FORWARDED_RULE, "high", path, line)])
                self.assertFalse(scan(manifest.replace('"true"', '"false"')))

    def test_kubernetes_pairs_fields_within_the_same_env_item(self):
        manifest = f"""apiVersion: v1
kind: Pod
spec:
  containers:
  - name: app
    env:
    - value: "TRUE" # order can differ
      name: {_FORWARDED}
  initContainers:
  - name: init
    env:
    - name: {_LEGACY}
      value: '1'
  ephemeralContainers:
  - name: extra
    env:
    - name: {_FORWARDED}
      value: "true"
"""
        self.assertEqual(_locations(_pod(manifest)), [
            (_FORWARDED_RULE, "high", _KUBE_PATH, 7),
            (_LEGACY_RULE, "medium", _KUBE_PATH, 13),
            (_FORWARDED_RULE, "high", _KUBE_PATH, 18),
        ])

    def test_kubernetes_disabled_indirect_and_out_of_scope_occurrences(self):
        manifest = f"""apiVersion: v1
kind: Pod
metadata:
  annotations:
    {_FORWARDED}: "true"
spec:
  containers:
  - name: disabled
    env:
    - name: {_FORWARDED}
      value: "false"
    - name: {_LEGACY}
      value: "0"
    - name: OTHER_FLAG
      value: "true"
    command:
    - {_FORWARDED}=true
  - name: indirect
    env:
    - name: {_FORWARDED}
      valueFrom:
        configMapKeyRef:
          name: example
          key: feature
    - name: OTHER_FLAG
      value: "true"
    # - name: {_FORWARDED}
    #   value: "true"
  - name: malformed
    env:
    - name: {_FORWARDED}
      value: true
    - name: {_LEGACY}
      value: 1
  - name: override
    env:
    - name: {_FORWARDED}
      value: "true"
    - name: {_FORWARDED}
      value: "false"
"""
        self.assertFalse(_pod(manifest))

    def test_top_level_configuration_objects_and_services_are_not_workloads(self):
        manifest = f"""apiVersion: v1
kind: ConfigMap
data:
  {_FORWARDED}: "true"
---
apiVersion: v1
kind: Service
spec:
  containers:
  - name: fixture
    env:
    - name: {_LEGACY}
      value: '1'
---
apiVersion: example.test/v1
kind: Pod
spec:
  containers:
  - name: fixture
    env:
    - name: {_FORWARDED}
      value: "true"
"""
        self.assertFalse(scan_config(_KUBE_PATH, manifest))

    def test_workload_dispatch_uses_nested_pod_spec(self):
        manifest = f"""apiVersion: batch/v1
kind: CronJob
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
          - name: app
            env:
            - name: {_FORWARDED}
              value: "true"
"""
        self.assertEqual(_locations(scan_config(_KUBE_PATH, manifest)), [
            (_FORWARDED_RULE, "high", _KUBE_PATH, 12),
        ])

    def test_compose_production_startup_details_in_both_environment_forms(self):
        manifest = f"""services:
  app-map:
    environment:
      ASPNETCORE_ENVIRONMENT: Production
      {_CAPTURE_STARTUP}: true
      {_DETAILED_ERRORS}: 1
  app-list:
    environment:
      - DOTNET_ENVIRONMENT=production
      - {_DETAILED_ERRORS}=TRUE
      - {_CAPTURE_STARTUP}=1
"""
        self.assertEqual(_locations(_compose(manifest)), [
            (_STARTUP_DETAILS_RULE, "medium", _COMPOSE_PATH, 6),
            (_STARTUP_DETAILS_RULE, "medium", _COMPOSE_PATH, 10),
        ])

    def test_compose_production_startup_details_require_three_unambiguous_literals(self):
        manifest = f"""services:
  app:
    environment:
      ASPNETCORE_ENVIRONMENT: Production
      {_CAPTURE_STARTUP}: true
      {_DETAILED_ERRORS}: true
"""
        controls = {
            "capture disabled": manifest.replace(f"{_CAPTURE_STARTUP}: true", f"{_CAPTURE_STARTUP}: false"),
            "details disabled": manifest.replace(f"{_DETAILED_ERRORS}: true", f"{_DETAILED_ERRORS}: 0"),
            "no explicit environment": manifest.replace("      ASPNETCORE_ENVIRONMENT: Production\n", ""),
            "development": manifest.replace("Production", "Development"),
            "conflicting alias": manifest + "      DOTNET_ENVIRONMENT: Staging\n",
            "dynamic alias": manifest + "      DOTNET_ENVIRONMENT: ${ENVIRONMENT:-Production}\n",
            "inherited alias": manifest + "      DOTNET_ENVIRONMENT:\n",
            "different services": manifest.replace(
                f"      {_DETAILED_ERRORS}: true",
                f"  other:\n    environment:\n      {_DETAILED_ERRORS}: true",
            ),
        }
        for case, text in controls.items():
            with self.subTest(case=case):
                self.assertFalse(_compose(text))

        consistent = manifest + "      DOTNET_ENVIRONMENT: production\n"
        self.assertEqual(_locations(_compose(consistent)), [
            (_STARTUP_DETAILS_RULE, "medium", _COMPOSE_PATH, 6),
        ])

    def test_kubernetes_production_startup_details_use_the_details_value_line(self):
        manifest = f"""apiVersion: v1
kind: Pod
spec:
  containers:
  - name: app
    env:
    - name: DOTNET_ENVIRONMENT
      value: Production
    - name: {_CAPTURE_STARTUP}
      value: "1"
    - value: 'True'
      name: {_DETAILED_ERRORS}
"""
        self.assertEqual(_locations(_pod(manifest)), [
            (_STARTUP_DETAILS_RULE, "medium", _KUBE_PATH, 11),
        ])
        self.assertFalse(_pod(manifest.replace("'True'", "'false'")))
        self.assertFalse(_pod(manifest.replace('"1"', "1")))

    def test_kubernetes_production_startup_details_do_not_combine_dynamic_or_split_settings(self):
        manifest = f"""apiVersion: v1
kind: Pod
spec:
  containers:
  - name: app
    env:
    - name: ASPNETCORE_ENVIRONMENT
      value: Production
    - name: {_CAPTURE_STARTUP}
      value: "true"
"""
        detail = f"""    - name: {_DETAILED_ERRORS}
      value: "true"
"""
        sources = {
            "alias from ConfigMap": manifest + detail + """    - name: DOTNET_ENVIRONMENT
      valueFrom:
        configMapKeyRef:
          name: deployment
          key: environment
""",
            "alias from substitution": manifest + detail + """    - name: DOTNET_ENVIRONMENT
      value: "$(APP_ENVIRONMENT)"
""",
            "details from ConfigMap": manifest + f"""    - name: {_DETAILED_ERRORS}
      valueFrom:
        configMapKeyRef:
          name: deployment
          key: diagnostics
""",
            "different containers": manifest + "  - name: other\n    env:\n" + detail,
        }
        for case, text in sources.items():
            with self.subTest(case=case):
                self.assertFalse(_pod(text))

    def test_compose_jwt_http_metadata_and_empty_metadata_fallback(self):
        manifest = f"""services:
  app-map:
    environment:
      {_JWT_REQUIRE_HTTPS}: false
      {_JWT_AUTHORITY}: https://authority.invalid
      {_JWT_METADATA}: http://metadata.invalid/discovery
  app-list:
    environment:
      - '{_JWT_REQUIRE_HTTPS.upper()}=FaLsE'
      - '{_JWT_METADATA}='
      - '{_JWT_AUTHORITY}=HTTP://authority.invalid:8080/realm'
"""
        findings = _compose(manifest)
        self.assertEqual(_locations(findings), [
            (_JWT_METADATA_RULE, "medium", _COMPOSE_PATH, 4),
            (_JWT_METADATA_RULE, "medium", _COMPOSE_PATH, 9),
        ])
        for finding in findings:
            self.assertNotIn(".invalid", finding.message + finding.remediation)

    def test_compose_jwt_https_check_requires_an_explicit_false_literal_and_an_absolute_address(self):
        manifest = f"""services:
  app:
    environment:
      {_JWT_REQUIRE_HTTPS}: "false"
      {_JWT_AUTHORITY}: http://issuer.invalid
"""
        controls = {
            "HTTPS": manifest.replace("http://", "https://"),
            "HTTPS required": manifest.replace('"false"', '"true"'),
            "numeric flag": manifest.replace('"false"', '"0"'),
            "different scheme": manifest.replace(_JWT_AUTHORITY, _JWT_AUTHORITY.replace("__Bearer__", "__Other__")),
            "split services": manifest.replace(
                f"      {_JWT_AUTHORITY}:",
                f"  other:\n    environment:\n      {_JWT_AUTHORITY}:",
            ),
            "development": manifest + "      DOTNET_ENVIRONMENT: Development\n",
        }
        for address in ("issuer.invalid", "http://", "http:///metadata", "http://[::1", "http://issuer.invalid:bad",
                        "http://issuer.invalid/${ROUTE}", "http://issuer.invalid/not literal"):
            controls[address] = manifest.replace("http://issuer.invalid", address)
        for case, text in controls.items():
            with self.subTest(case=case):
                self.assertFalse(_compose(text))

    def test_compose_jwt_metadata_address_takes_precedence_even_when_unresolved(self):
        manifest = f"""services:
  app:
    environment:
      {_JWT_REQUIRE_HTTPS}: false
      {_JWT_AUTHORITY}: http://issuer.invalid
"""
        controls = {
            "HTTPS metadata": f"      {_JWT_METADATA.lower()}: https://metadata.invalid\n",
            "dynamic metadata": f"      {_JWT_METADATA}: ${{JWT_METADATA}}\n",
            "inherited metadata": f"      {_JWT_METADATA}:\n",
            "null metadata": f"      {_JWT_METADATA}: null\n",
            "ambiguous casing": f"      {_JWT_REQUIRE_HTTPS.lower()}: true\n",
        }
        for case, entry in controls.items():
            with self.subTest(case=case):
                self.assertFalse(_compose(manifest + entry))

        explicit_empty = manifest + f'      {_JWT_METADATA}: ""\n'
        self.assertEqual(_locations(_compose(explicit_empty)), [
            (_JWT_METADATA_RULE, "medium", _COMPOSE_PATH, 4),
        ])

    def test_kubernetes_jwt_http_metadata_uses_literals_in_one_container(self):
        manifest = f"""apiVersion: v1
kind: Pod
spec:
  containers:
  - name: app
    env:
    - name: {_JWT_AUTHORITY}
      value: http://issuer.invalid
    - value: "false"
      name: {_JWT_REQUIRE_HTTPS}
"""
        self.assertEqual(_locations(_pod(manifest)), [
            (_JWT_METADATA_RULE, "medium", _KUBE_PATH, 9),
        ])
        controls = {
            "unquoted boolean": manifest.replace('"false"', "false"),
            "explicit HTTPS metadata": manifest + f"""    - name: {_JWT_METADATA}
      value: https://metadata.invalid
""",
            "dynamic metadata": manifest + f"""    - name: {_JWT_METADATA}
      value: "$(DISCOVERY_ENDPOINT)"
""",
            "looked up metadata": manifest + f"""    - name: {_JWT_METADATA}
      valueFrom:
        configMapKeyRef:
          name: deployment
          key: metadata
""",
            "development": manifest + """    - name: ASPNETCORE_ENVIRONMENT
      value: Development
""",
            "split containers": manifest.replace('    - value: "false"', '  - name: other\n    env:\n    - value: "false"'),
        }
        for case, text in controls.items():
            with self.subTest(case=case):
                self.assertFalse(_pod(text))


if __name__ == "__main__":
    unittest.main()
