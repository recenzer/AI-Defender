"""Verify new deployment and credential diagnostics through the local scan command."""

import json
import unittest

from aidefender.secrets import redact_credentials
from release_fixtures import check_pair, scan_text


_COMPOSE = (
    ("APPARMOR-OFF", "security_opt:\n      - apparmor:unconfined", "security_opt:\n      - apparmor=default"),
    ("SELINUX-OFF", "security_opt:\n      - label=disable", "security_opt:\n      - label=type:container_t"),
    ("NEW-PRIVILEGES-ALLOWED", "security_opt:\n      - no-new-privileges=false",
     "security_opt:\n      - no-new-privileges:true"),
    ("BUILD-HOST-NETWORK", "build:\n      context: .\n      network: host",
     "build:\n      context: .\n      network: none"),
)
_ADMIN = (
    ("ANONYMOUS-CLUSTER-ADMIN", "Group", "system:unauthenticated", "maintenance"),
    ("ALL-AUTHENTICATED-CLUSTER-ADMIN", "Group", "system:authenticated", "maintenance"),
    ("DEFAULT-SA-CLUSTER-ADMIN", "ServiceAccount", "default", "maintenance"),
)
_SERVICES = (
    ("REDIS-PARALLEL-PLAINTEXT-LISTENER", "redis.conf",
     "bind 0.0.0.0\nport 6379\ntls-port 6380", "port 6379", "port 0", 2),
    ("REDIS-CLUSTER-PLAINTEXT", "redis.conf",
     "tls-port 6380\nport 0\ncluster-enabled yes\ntls-cluster no", "tls-cluster no", "tls-cluster yes", 4),
    ("REDIS-REPLICATION-PLAINTEXT", "redis.conf",
     "tls-port 6380\nport 0\nreplicaof redis.example.test 6380\ntls-replication no",
     "tls-replication no", "tls-replication yes", 4),
    ("GRAFANA-AUTH-PROXY-NO-ALLOWLIST", "grafana.ini", "[auth.proxy]\nenabled=true\nwhitelist=",
     "whitelist=", "whitelist=192.0.2.0/24", 1),
    ("GRAFANA-OAUTH-TLS-VERIFY-OFF", "grafana.ini",
     "[auth.generic_oauth]\nenabled=true\ntls_skip_verify_insecure=true",
     "tls_skip_verify_insecure=true", "tls_skip_verify_insecure=false", 1),
    ("ELASTIC-TRANSPORT-VERIFY-OFF", "elasticsearch.yml",
     "xpack.security.transport.ssl.enabled: true\nxpack.security.transport.ssl.verification_mode: none",
     "mode: none", "mode: full", 2),
    ("ELASTIC-TRANSPORT-TLS-OFF", "elasticsearch.yml",
     "discovery.type: multi-node\nxpack.security.enabled: true\nxpack.security.transport.ssl.enabled: false",
     "ssl.enabled: false", "ssl.enabled: true", 3),
)
_HEX = "ab1234" * 11
_MIXED = "aB3Cd5" * 11
_TOKENS = (
    ("databricks-token", "dapi" + _HEX[:32] + "-3"),
    ("digitalocean-token", "dop_v1_" + _HEX[:64]),
    ("doppler-token", "dp.pt." + _MIXED[:43]),
    ("dynatrace-token", "dt0c01." + _MIXED[:24] + "." + _MIXED[:64]),
    ("easypost-token", "EZAK" + _MIXED[:54]),
    ("linear-token", "lin_api_" + _MIXED[:40]),
    ("postman-token", "PMAK-" + _HEX[:24] + "-" + _HEX[:34]),
    ("prefect-token", "pnu_" + _MIXED[:36]),
    ("shippo-live-token", "shippo_live_" + _HEX[:40]),
    ("shopify-admin-token", "shpat_" + _HEX[:32]),
)
_POD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n"
_RBAC = "apiVersion: rbac.authorization.k8s.io/v1\n"
_NETPOL = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: app\nspec:\n  podSelector: {}\n"
_RESOURCES = (
    ("WINDOWS-ADMIN-USER", _POD + "  os:\n    name: windows\n  containers:\n  - name: app\n    image: app\n"
     "    securityContext:\n      windowsOptions:\n        runAsUserName: ContainerAdministrator\n",
     "ContainerAdministrator", "ContainerUser", 13),
    ("NETPOL-ALLOW-ALL-INGRESS", _NETPOL + "  policyTypes: [Ingress]\n  ingress:\n  - {}\n",
     "ingress:\n  - {}", "ingress: []", 9),
    ("NETPOL-ALLOW-ALL-EGRESS", _NETPOL + "  policyTypes:\n  - Egress\n  egress: [{}]\n",
     "[{}]", "[]", 9),
    ("SERVICE-EXTERNAL-IPS", "apiVersion: v1\nkind: Service\nmetadata:\n  name: app\nspec:\n"
     "  selector:\n    app: web\n  ports:\n  - port: 443\n  externalIPs:\n  - 192.0.2.10\n",
     "externalIPs:\n  - 192.0.2.10", "externalIPs: []", 11),
    ("VALIDATION-FAIL-OPEN", "apiVersion: admissionregistration.k8s.io/v1\n"
     "kind: ValidatingWebhookConfiguration\nmetadata:\n  name: validators\nwebhooks:\n"
     "- name: app.example.test\n  failurePolicy: Ignore\n  sideEffects: None\n"
     "  admissionReviewVersions: [v1]\n  clientConfig:\n    url: https://app.example.test/validate\n"
     "  rules:\n  - apiGroups: ['']\n    apiVersions: [v1]\n    operations: [CREATE]\n    resources: [pods]\n",
     "failurePolicy: Ignore", "failurePolicy: Fail", 7),
    ("LONG-LIVED-SA-TOKEN", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: account\n  annotations:\n"
     "    kubernetes.io/service-account.name: app\ntype: kubernetes.io/service-account-token\n",
     "kubernetes.io/service-account-token", "Opaque", 7),
)
_WILDCARDS = _RBAC + """kind: ClusterRole
metadata:
  name: app
rules:
- apiGroups:
  - '*'
  resources: ["*"]
  verbs:
  - '*'
"""


class ConfigExpansionTests(unittest.TestCase):
    def test_compose(self):
        prefix = "services:\n  app:\n    image: app\n    "
        for rule, unsafe, fixed in _COMPOSE:
            check_pair(self, "CFG-COMPOSE-" + rule, "compose.yaml", prefix + unsafe, prefix + fixed,
                       line=unsafe.count("\n") + 4)

    def test_compose_security_options_use_the_last_setting_per_service(self):
        prefix = "services:\n  app:\n    image: app\n    security_opt:\n"
        corrected = prefix + "      - apparmor=unconfined\n      - apparmor=default\n"
        corrected += "      - no-new-privileges=false\n      - no-new-privileges\n"
        code, report = scan_text("compose.yaml", corrected)
        self.assertEqual((code, report["findings"]), (0, []))
        code, report = scan_text("compose.yaml", corrected +
                                 "  worker:\n    image: worker\n    security_opt:\n      - apparmor=unconfined\n")
        self.assertEqual(code, 0)
        self.assertEqual([(item["rule"], item["line"]) for item in report["findings"]],
                         [("CFG-COMPOSE-APPARMOR-OFF", 12)])

    def test_manifest_policy(self):
        for rule, text, unsafe, fixed, line in _RESOURCES:
            check_pair(self, "CFG-KUBE-" + rule, "manifest.yaml", text, text.replace(unsafe, fixed), line=line)

    def test_network_policy_only_reports_selected_direction_and_namespace_wide_scope(self):
        for text in (
            _NETPOL + "  policyTypes: [Ingress]\n  egress: [{}]\n",
            _NETPOL.replace("podSelector: {}", "podSelector:\n    matchLabels:\n      app: frontend") +
            "  ingress: [{}]\n",
            _NETPOL + "  egress:\n  - to:\n    - namespaceSelector: {}\n    ports:\n    - port: 443\n",
        ):
            with self.subTest(text=text):
                code, report = scan_text("policy.yaml", text)
                self.assertEqual((code, report["findings"]), (0, []))

    def test_bindings(self):
        prefix = _RBAC + "kind: ClusterRoleBinding\nmetadata:\n  name: app\nroleRef:\n"
        prefix += "  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n"
        for rule, kind, unsafe, fixed in _ADMIN:
            extra = "  namespace: app\n" if kind == "ServiceAccount" else "  apiGroup: rbac.authorization.k8s.io\n"
            text = prefix + f"- kind: {kind}\n  name: {unsafe}\n" + extra
            check_pair(self, "CFG-KUBE-" + rule, "binding.yml", text,
                       text.replace(f"name: {unsafe}", f"name: {fixed}"), line=11)
        code, report = scan_text(
            "binding.yml", prefix + "- kind: Group\n  name: system:authenticated\n  apiGroup: unrelated.example\n",
        )
        self.assertEqual((code, report["findings"]), (0, []))

    def test_wildcards_must_coincide_in_an_unrestricted_rule(self):
        check_pair(self, "CFG-KUBE-WILDCARD-CLUSTER-ROLE", "role.yml", _WILDCARDS,
                   _WILDCARDS.replace('resources: ["*"]', 'resources: ["pods"]'), line=10)
        for text in (
            _WILDCARDS + '  resourceNames: ["app"]\n',
            _WILDCARDS.replace("  verbs:\n  - '*'", '- apiGroups: ["batch"]\n  verbs: ["*"]'),
            _WILDCARDS.replace("kind: ClusterRole", "kind: Role"),
        ):
            with self.subTest(text=text):
                code, report = scan_text("role.yml", text)
                self.assertEqual((code, report["findings"]), (0, []))

    def test_windows_ignores_linux_only_security_contexts(self):
        text = _POD + """  os:
    name: windows
  securityContext:
    seccompProfile:
      type: Unconfined
  containers:
  - name: app
    image: app
    securityContext:
      appArmorProfile:
        type: Unconfined
      seccompProfile:
        type: Unconfined
      procMount: Unmasked
"""
        for manifest in (text, text.replace("  os:\n    name: windows", "  nodeSelector:\n    kubernetes.io/os: windows")):
            code, report = scan_text("pod.yml", manifest)
            self.assertEqual((code, report["findings"]), (0, []))

    def test_service_configurations(self):
        for rule, path, text, unsafe, fixed, line in _SERVICES:
            check_pair(self, "CFG-" + rule, path, text, text.replace(unsafe, fixed), line=line)

    def test_service_settings_are_scoped(self):
        for path, text in (
            ("redis.conf", "tls-port 6380\ntls-cluster no\ntls-replication no"),
            ("redis.conf", "bind 127.0.0.1\nport 6379\ntls-port 6380"),
            ("grafana.ini", "[auth.generic_oauth]\nenabled=false\ntls_skip_verify_insecure=true"),
            ("grafana.ini", "[plugin.example]\nwhitelist=\ncookie_samesite=disabled"),
            ("elasticsearch.yml", "discovery.type: single-node\nxpack.security.enabled: true\n"
             "xpack.security.transport.ssl.enabled: false"),
            ("elasticsearch.yml", "other:\n  xpack.security.transport.ssl.enabled: true\n"
             "  xpack.security.transport.ssl.verification_mode: none"),
        ):
            with self.subTest(path=path, text=text):
                code, report = scan_text(path, text)
                self.assertEqual((code, report["findings"]), (0, []))

    def test_credential_formats_and_boundaries(self):
        for rule, token in _TOKENS:
            check_pair(self, "secret." + rule, "settings.txt", "TOKEN=" + token,
                       "TOKEN=${TOKEN_FROM_ENV}", line=1)
            with self.subTest(rule=rule):
                self.assertEqual(redact_credentials(f"[{token}]"), "[[redacted-secret]]")
                code, report = scan_text("settings.txt", "TOKEN=" + token)
                self.assertEqual(code, 1)
                self.assertNotIn(token, json.dumps(report))
                variants = ("X_" + token, token + "9", token + "_EXTRA", token[:-1])
                if rule == "databricks-token":
                    variants = variants[:-1] + (token[:-3],)
                code, report = scan_text("settings.txt", "\n".join(variants))
                self.assertEqual((code, report["findings"]), (0, []))


if __name__ == "__main__":
    unittest.main()
