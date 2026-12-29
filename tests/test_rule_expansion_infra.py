"""Replay restricted and unsafe offline snapshots through the infrastructure CLI."""

from copy import deepcopy
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from aidefender.cli import main
from test_infra_release_checks import _CONTAINER, _plan
from test_php_snapshot import snapshot as php
from test_ssh_snapshot import snapshot as ssh
from test_ufw_snapshot import _snapshot as ufw
from test_windows_snapshot import _FULL as WINDOWS
from test_workload_snapshot import container, pod


_TERRAFORM = (
    ("aws_ebs_encryption_by_default", "enabled", True, False, "TF-EBS-DEFAULT-ENCRYPTION-OFF", 0),
    ("aws_ebs_volume", "encrypted", True, False, "TF-EBS-VOLUME-UNENCRYPTED", 1),
    ("aws_ebs_snapshot_block_public_access", "state", "block-all-sharing", "unblocked", "TF-EBS-SNAPSHOT-PUBLIC-BLOCK-OFF", 0),
    ("aws_efs_file_system", "encrypted", True, False, "TF-EFS-STORAGE-UNENCRYPTED", 1),
    ("aws_db_instance", "deletion_protection", True, False, "TF-RDS-DELETION-PROTECTION-OFF", 0),
    ("aws_db_instance", "skip_final_snapshot", False, True, "TF-RDS-FINAL-SNAPSHOT-SKIPPED", 0),
    ("aws_dynamodb_table", "deletion_protection_enabled", True, False, "TF-DYNAMODB-DELETION-PROTECTION-OFF", 0),
    ("aws_dynamodb_table", "point_in_time_recovery.enabled", True, False, "TF-DYNAMODB-PITR-OFF", 0),
    ("aws_s3_bucket_versioning", "versioning_configuration.status", "Enabled", "Suspended", "TF-S3-VERSIONING-OFF", 0),
    ("aws_s3_bucket_ownership_controls", "rule.object_ownership", "BucketOwnerEnforced", "ObjectWriter",
     "TF-S3-EXTERNAL-OBJECT-OWNERSHIP", 0),
    ("aws_ecr_repository", "image_tag_mutability", "IMMUTABLE", "MUTABLE", "TF-ECR-TAGS-MUTABLE", 0),
    ("aws_opensearch_domain", "encrypt_at_rest.enabled", True, False, "TF-OPENSEARCH-STORAGE-UNENCRYPTED", 1),
    ("aws_opensearch_domain", "node_to_node_encryption.enabled", True, False, "TF-OPENSEARCH-NODE-ENCRYPTION-OFF", 1),
    ("aws_opensearch_domain", "domain_endpoint_options.enforce_https", True, False, "TF-OPENSEARCH-HTTPS-NOT-REQUIRED", 1),
    ("aws_opensearch_domain", "domain_endpoint_options.tls_security_policy", "Policy-Min-TLS-1-2-2019-07",
     "Policy-Min-TLS-1-0-2019-07", "TF-OPENSEARCH-TLS10-ALLOWED", 0),
    ("aws_opensearch_domain", "advanced_security_options.enabled", True, False, "TF-OPENSEARCH-FINE-GRAINED-ACCESS-OFF", 0),
    ("aws_elasticache_replication_group", "at_rest_encryption_enabled", True, False, "TF-ELASTICACHE-STORAGE-UNENCRYPTED", 0),
    ("aws_elasticache_replication_group", "transit_encryption_enabled", True, False, "TF-ELASTICACHE-TRANSPORT-UNENCRYPTED", 1),
    ("aws_elasticache_replication_group", "transit_encryption_mode", "required", "preferred",
     "TF-ELASTICACHE-CLEARTEXT-MIGRATION-MODE", 0),
    ("aws_lb", "drop_invalid_header_fields", True, False, "TF-ALB-INVALID-HEADERS-FORWARDED", 0),
    ("aws_lb", "desync_mitigation_mode", "defensive", "monitor", "TF-ALB-DESYNC-MONITOR-ONLY", 0),
    ("aws_lb", "access_logs.enabled", True, False, "TF-ALB-ACCESS-LOGGING-OFF", 0),
    ("aws_cloudwatch_log_group", "retention_in_days", 30, 0, "TF-LOG-GROUP-RETENTION-UNBOUNDED", 0),
    ("aws_secretsmanager_secret", "recovery_window_in_days", 30, 0, "TF-SECRET-IMMEDIATE-DELETION", 0),
    ("aws_cloudfront_distribution", "default_cache_behavior.viewer_protocol_policy", "redirect-to-https", "allow-all",
     "TF-CLOUDFRONT-VIEWER-HTTP", 0),
    ("aws_redshift_cluster", "encrypted", True, False, "TF-REDSHIFT-STORAGE-UNENCRYPTED", 1),
    ("aws_redshift_cluster", "publicly_accessible", False, True, "TF-REDSHIFT-PUBLIC-ACCESS", 1),
    ("aws_msk_cluster", "client_authentication.unauthenticated", False, True, "TF-MSK-UNAUTHENTICATED-CLIENTS", 1),
    ("aws_msk_cluster", "encryption_info.encryption_in_transit.client_broker", "TLS", "TLS_PLAINTEXT",
     "TF-MSK-CLEARTEXT-CLIENTS", 1),
    ("aws_eks_cluster", "enabled_cluster_log_types", ["api", "audit"], ["api"], "TF-EKS-AUDIT-LOGGING-OFF", 0),
)
_SSH = (
    ("SSH-SNAPSHOT-HOSTBASED-ONLY",
     {"authenticationmethods": "hostbased", "hostbasedauthentication": "yes"},
     {"authenticationmethods": "publickey,hostbased", "hostbasedauthentication": "yes"}),
    ("SSH-SNAPSHOT-AGENT-FORWARDING",
     {"allowagentforwarding": "yes", "disableforwarding": "no", "x11forwarding": "no", "x11uselocalhost": "yes"},
     {"allowagentforwarding": "yes", "disableforwarding": "yes"}),
    ("SSH-SNAPSHOT-TUNNEL-ALLOWED",
     {"permittunnel": "point-to-point", "disableforwarding": "no", "x11forwarding": "no", "x11uselocalhost": "yes"},
     {"permittunnel": "yes", "disableforwarding": "yes"}),
    ("SSH-SNAPSHOT-USER-RHOSTS-TRUST",
     {"authenticationmethods": "publickey,hostbased", "hostbasedauthentication": "yes", "ignorerhosts": "no"},
     {"authenticationmethods": "publickey,hostbased", "hostbasedauthentication": "yes", "ignorerhosts": "yes"}),
    ("SSH-SNAPSHOT-SFTP-TCP-FORWARDING",
     {"forcecommand": "internal-sftp -d /upload", "permitopen": "any", "disableforwarding": "no",
      "allowtcpforwarding": "local", "x11forwarding": "no", "x11uselocalhost": "yes"},
     {"forcecommand": "internal-sftp -d /upload", "permitopen": "any", "disableforwarding": "yes"}),
)
_DOCKER = (
    ("CONTAINER-HOST-CGROUPNS", "HostConfig", {"CgroupnsMode": "host"}, {"CgroupnsMode": "private"}, 0),
    ("CONTAINER-WRITABLE-ROOT", "HostConfig", {"ReadonlyRootfs": False}, {"ReadonlyRootfs": True}, 0),
    ("CONTAINER-PEER-PID-NAMESPACE", "HostConfig", {"PidMode": "container:synthetic-peer"}, {"PidMode": ""}, 0),
    ("CONTAINER-DEVICE-ACCESS-ALL", "HostConfig", {"DeviceCgroupRules": ["a *:* rwm"]},
     {"DeviceCgroupRules": ["c 116:1 rw"]}, 1),
    ("CONTAINER-SENSITIVE-HOST-DEVICE", "HostConfig", {"Devices": [{"PathOnHost": "/dev/mem"}]},
     {"Devices": [{"PathOnHost": "/dev/zero"}]}, 1),
    ("CONTAINER-SYSTEM-PATHS-UNCONFINED", "HostConfig", {"MaskedPaths": [], "ReadonlyPaths": []},
     {"MaskedPaths": ["/proc/kcore"], "ReadonlyPaths": ["/proc/sys"]}, 0),
    ("CONTAINER-HOST-KERNEL-CAPABILITY", "HostConfig", {"CapAdd": ["CAP_SYS_MODULE"]},
     {"CapAdd": ["NET_BIND_SERVICE"]}, 1),
    ("CONTAINER-BIDIRECTIONAL-MOUNT-PROPAGATION", "Mounts",
     [{"Type": "bind", "Source": "/opt/synthetic/mount", "Propagation": "rshared"}],
     [{"Type": "bind", "Source": "/opt/synthetic/mount", "Propagation": "rslave"}], 0),
)
_WORKLOAD = (
    ("WORKLOAD-CAP-KERNEL-ACCESS", "container", {"capabilities": {"add": ["SYS_MODULE"], "drop": ["ALL"]}},
     {"capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]}}, 1),
    ("WORKLOAD-CAP-NET-ADMIN", "container", {"capabilities": {"add": ["NET_ADMIN"], "drop": ["ALL"]}},
     {"capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]}}, 0),
    ("WORKLOAD-CAP-PROCESS-TRACE", "container", {"capabilities": {"add": ["SYS_PTRACE"], "drop": ["ALL"]}},
     {"capabilities": {"drop": ["ALL"]}}, 0),
    ("WORKLOAD-PROC-MASK-OFF", "container", {"procMount": "Unmasked"}, {"procMount": "Default"}, 0),
    ("WORKLOAD-POD-PID-SHARED", "pod", {"shareProcessNamespace": True}, {"shareProcessNamespace": False}, 0),
    ("WORKLOAD-DEFAULT-SERVICE-ACCOUNT-TOKEN", "pod", {"automountServiceAccountToken": True},
     {"automountServiceAccountToken": True, "serviceAccountName": "synthetic-reader"}, 0),
    ("WORKLOAD-BIDIRECTIONAL-MOUNT-PROPAGATION", "mount", "Bidirectional", "HostToContainer", 1),
)
_HTTP = (
    ("HTTP-CORS-ORIGIN-NOT-SERIALIZED", [["Access-Control-Allow-Origin", "https://app.example.invalid/"]],
     [["Access-Control-Allow-Origin", "https://app.example.invalid"]], 200),
    ("HTTP-CLEAR-SITE-DATA-UNQUOTED", [["Clear-Site-Data", 'cookies, "storage"']],
     [["Clear-Site-Data", '"cookies", "storage"']], 200),
    ("HTTP-LENGTH-CONFLICT", [["Content-Length", "13"], ["Content-Length", "12"]],
     [["Content-Length", "012, 12"]], 200),
    ("HTTP-TRANSFER-WITH-LENGTH", [["Transfer-Encoding", "chunked"], ["Content-Length", "12"]],
     [["Transfer-Encoding", "chunked"]], 200),
    ("HTTP-HTTPS-REDIRECT-TO-HTTP", [["Location", "http://app.example.invalid/path"]],
     [["Location", "/path"]], 302),
    ("HTTP-COOKIE-PREFIX-ATTRIBUTES", [["Set-Cookie", "__Host-synthetic=value; Secure; Path=/nested; Domain=example.invalid"]],
     [["Set-Cookie", "__Host-synthetic=value; Secure; Path=/"]], 200),
)
_WINDOWS = (
    ("WINDOWS-DEFENDER-BEHAVIOR-OFF", "defender", "BehaviorMonitorEnabled", False, True),
    ("WINDOWS-DEFENDER-DOWNLOAD-SCAN-OFF", "defender", "IoavProtectionEnabled", False, True),
    ("WINDOWS-DEFENDER-SIGNATURES-STALE", "defender", "AntivirusSignatureAge", 10, 7),
    ("WINDOWS-FIREWALL-DROP-LOGGING-OFF", "firewall", "LogBlocked", "False", "True"),
)
_PHP = (
    ("PHP-VERSION-HEADER-ENABLED", "expose_php", "On", "Off"),
    ("PHP-EXCEPTION-ARGUMENTS-RETAINED", "zend.exception_ignore_args", "Off", "On"),
    ("PHP-SESSION-COOKIE-DOMAIN-SHARED", "session.cookie_domain", ".example.invalid", ""),
)
_UFW = (
    ("UFW-LOGGING-OFF", "Logging: off", "Logging: on (low)"),
    ("UFW-DEFAULT-ROUTED-ALLOW", "allow (routed)", "disabled (routed)"),
)
RULE_IDS = {
    "terraform": tuple(case[-2] for case in _TERRAFORM),
    **{group: tuple(case[0] for case in cases) for group, cases in (
        ("ssh", _SSH), ("docker", _DOCKER), ("kubernetes", _WORKLOAD), ("http", _HTTP),
        ("windows", _WINDOWS), ("php", _PHP), ("ufw", _UFW),
    )},
}


def _nested(path, value):
    head, dot, tail = path.partition(".")
    return {head: [_nested(tail, value)] if dot else value}


def _workload(scope, fields):
    if scope == "pod":
        return pod(**fields)
    if scope == "mount":
        return pod(containers=[container(securityContext={**container()["securityContext"], "privileged": True,
                                                           "allowPrivilegeEscalation": True},
                                         volumeMounts=[{"name": "work", "mountPath": "/opt/work",
                                                        "mountPropagation": fields}])],
                   volumes=[{"name": "work", "emptyDir": {}}])
    context = {"hostUsers": False} if "procMount" in fields else {}
    return pod(containers=[container(securityContext={**container()["securityContext"], **fields})], **context)


class InfrastructureRuleExpansion(unittest.TestCase):
    def run_cli(self, command, snapshot, expected=(), status=0):
        stdout, stderr = StringIO(), StringIO()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot"
            path.write_text(snapshot if isinstance(snapshot, str) else json.dumps(snapshot), encoding="utf-8")
            with redirect_stdout(stdout), redirect_stderr(stderr):
                result = main([command, str(path)])
        self.assertEqual(result, status, stdout.getvalue() + stderr.getvalue())
        report = json.loads(stdout.getvalue())
        self.assertCountEqual([row["rule"] for row in report["findings"]], expected)
        self.assertEqual(report["incomplete"], status == 2)

    def test_terraform_modes_each_safe_risky_and_unknown(self):
        base = {
            "aws_db_instance": {"publicly_accessible": False, "storage_encrypted": True, "backup_retention_period": 7},
            "aws_eks_cluster": {"vpc_config": [{"endpoint_public_access": False}]},
            "aws_elasticache_replication_group": {"transit_encryption_enabled": True},
            "aws_lb": {"load_balancer_type": "application"},
        }
        for kind, field, safe, risky, rule, status in _TERRAFORM:
            with self.subTest(rule=rule):
                baseline = base.get(kind, {})
                positive = {**baseline, **_nested(field, risky)}
                positive_plan = _plan(kind, positive)
                self.run_cli("terraform-plan", positive_plan, [rule], status)
                self.run_cli("terraform-plan", _plan(kind, {**baseline, **_nested(field, safe)}))
                change = positive_plan["resource_changes"][0]["change"]
                change["after_unknown"] = _nested(field, True)
                self.run_cli("terraform-plan", positive_plan, ["TF-PLAN-UNRESOLVED"], 2)
        self.run_cli("terraform-plan", _plan("aws_lb", {"load_balancer_type": "network",
                                                       "drop_invalid_header_fields": False,
                                                       "desync_mitigation_mode": "monitor", "access_logs": [{"enabled": False}]}))
        self.run_cli("terraform-plan", _plan("aws_opensearch_domain", {
            "domain_endpoint_options": [{"enforce_https": False, "tls_security_policy": "Policy-Min-TLS-1-0-2019-07"}],
        }, {"domain_endpoint_options": [{"tls_security_policy": True}]}),
            ["TF-OPENSEARCH-HTTPS-NOT-REQUIRED", "TF-PLAN-UNRESOLVED"], 2)
        self.run_cli("terraform-plan", _plan("aws_lb", {"drop_invalid_header_fields": True},
                                            {"load_balancer_type": True}))
        self.run_cli("terraform-plan", _plan("aws_lb", {"drop_invalid_header_fields": False},
                                            {"load_balancer_type": True}), ["TF-PLAN-UNRESOLVED"], 2)
        eks = {**base["aws_eks_cluster"], "enabled_cluster_log_types": ["audit", None]}
        self.run_cli("terraform-plan", _plan("aws_eks_cluster", eks, {"enabled_cluster_log_types": [False, True]}))
        self.run_cli("terraform-plan", _plan("aws_eks_cluster", eks, {"enabled_cluster_log_types": [True, True]}),
                     ["TF-PLAN-UNRESOLVED"], 2)

    def test_ebs_destroy_resets_regional_safeguards_but_forget_does_not(self):
        for kind, rule in (
            ("aws_ebs_encryption_by_default", "TF-EBS-DEFAULT-ENCRYPTION-OFF"),
            ("aws_ebs_snapshot_block_public_access", "TF-EBS-SNAPSHOT-PUBLIC-BLOCK-OFF"),
        ):
            with self.subTest(rule=rule):
                plan = _plan(kind, None)
                plan["resource_changes"][0]["change"]["actions"] = ["delete"]
                self.run_cli("terraform-plan", plan, [rule])
                plan["resource_changes"][0]["change"]["actions"] = ["forget"]
                self.run_cli("terraform-plan", plan)

    def test_ssh_modes(self):
        for rule, risky, safe in _SSH:
            with self.subTest(rule=rule):
                self.run_cli("ssh-snapshot", ssh(**risky), [rule])
                self.run_cli("ssh-snapshot", ssh(**safe))

    def test_container_modes(self):
        for rule, field, risky, safe, status in _DOCKER:
            with self.subTest(rule=rule):
                snapshots = [{**_CONTAINER, field: {**_CONTAINER[field], **value} if isinstance(value, dict) else value}
                             for value in (risky, safe)]
                self.run_cli("container-snapshot", snapshots[0], [rule], status)
                self.run_cli("container-snapshot", snapshots[1])

    def test_workload_modes(self):
        for rule, scope, risky, safe, status in _WORKLOAD:
            with self.subTest(rule=rule):
                context = ["WORKLOAD-PRIVILEGED", "WORKLOAD-ESCALATION"] if scope == "mount" else []
                self.run_cli("workload", _workload(scope, risky), [rule, *context], status)
                self.run_cli("workload", _workload(scope, safe), context, int(bool(context)))

    def test_http_modes(self):
        for rule, risky, safe, status in _HTTP:
            with self.subTest(rule=rule):
                base = [["Strict-Transport-Security", "max-age=3600"]]
                self.run_cli("http-snapshot", {"scheme": "https", "status": status, "headers": base + risky}, [rule])
                self.run_cli("http-snapshot", {"scheme": "https", "status": status, "headers": base + safe})

    def test_windows_modes(self):
        for rule, section, field, risky, safe in _WINDOWS:
            with self.subTest(rule=rule):
                data = deepcopy(WINDOWS)
                record = data["defender"] if section == "defender" else data["firewall"]["profiles"][2]
                record[field] = risky
                self.run_cli("windows-snapshot", data, [rule])
                record[field] = safe
                self.run_cli("windows-snapshot", data)

    def test_php_modes(self):
        for rule, field, risky, safe in _PHP:
            with self.subTest(rule=rule):
                data = php()
                data["ini"][field] = risky
                self.run_cli("php-snapshot", data, [rule])
                self.run_cli("php-snapshot", {**data, "production": False})
                data["ini"][field] = safe
                self.run_cli("php-snapshot", data)

    def test_ufw_modes(self):
        for rule, risky, safe in _UFW:
            with self.subTest(rule=rule):
                self.run_cli("ufw-snapshot", ufw().replace(safe, risky), [rule])
                self.run_cli("ufw-snapshot", ufw())
