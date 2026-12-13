"""Exercise the release's offline infrastructure checks at their CLI entry points."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from aidefender import server_check


_ROOT = Path(__file__).resolve().parents[1]
_SSH = {
    "permitrootlogin": "no", "passwordauthentication": "no", "permitemptypasswords": "no",
    "authenticationmethods": "publickey", "strictmodes": "yes", "permituserenvironment": "no",
    "disableforwarding": "no", "gatewayports": "no", "allowtcpforwarding": "no", "permitlisten": "none",
    "kexalgorithms": "curve25519-sha256", "ciphers": "chacha20-poly1305@openssh.com",
    "macs": "hmac-sha2-256-etm@openssh.com", "hostkeyalgorithms": "ssh-ed25519,rsa-sha2-256",
    "pubkeyacceptedalgorithms": "ssh-ed25519,rsa-sha2-512",
}
_CONTAINER = {
    "Platform": "linux", "Config": {"User": "1000:1000"}, "Mounts": [],
    "HostConfig": {"Privileged": False, "NetworkMode": "bridge", "PidMode": "", "IpcMode": "private",
                   "UTSMode": "", "UsernsMode": "", "CapAdd": None, "SecurityOpt": None},
}
_CSP_CASES = (
    ("HTTP-HTML-CSP-UNSAFE-EVAL", "default-src 'self' 'unsafe-eval'", "script-src 'self'"),
    ("HTTP-HTML-CSP-UNSAFE-INLINE", "script-src-attr 'unsafe-inline'", "script-src-attr 'none'"),
    ("HTTP-HTML-CSP-SCRIPT-WILDCARD", "script-src-elem https:", "script-src-elem 'self'"),
)
_AWS_CASES = (
    ("aws_db_instance", "publicly_accessible", False, True, "TF-RDS-PUBLIC-ACCESS", 1),
    ("aws_db_instance", "storage_encrypted", True, False, "TF-RDS-STORAGE-UNENCRYPTED", 1),
    ("aws_db_instance", "backup_retention_period", 7, 0, "TF-RDS-AUTOMATED-BACKUPS-OFF", 0),
    ("aws_cloudtrail", "enable_logging", True, False, "TF-CLOUDTRAIL-LOGGING-OFF", 1),
    ("aws_cloudtrail", "enable_log_file_validation", True, False, "TF-CLOUDTRAIL-VALIDATION-OFF", 0),
    ("aws_cloudtrail", "is_multi_region_trail", True, False, "TF-CLOUDTRAIL-SINGLE-REGION", 0),
    ("aws_instance", "metadata_options", [{"http_endpoint": "enabled", "http_tokens": "required"}],
     [{"http_endpoint": "enabled", "http_tokens": "optional"}], "TF-EC2-IMDSV1-ALLOWED", 1),
    ("aws_eks_cluster", "vpc_config", [{"endpoint_public_access": False}],
     [{"endpoint_public_access": True, "public_access_cidrs": ["::/0"]}], "TF-EKS-PUBLIC-ENDPOINT-UNRESTRICTED", 1),
    ("aws_lambda_function_url", "authorization_type", "AWS_IAM", "NONE", "TF-LAMBDA-URL-NO-IAM-AUTH", 0),
)


def _plan(kind, values, unknown=None):
    return {"format_version": "1.2", "complete": True, "resource_changes": [{
        "type": kind, "mode": "managed", "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": ["create"], "after": values, "after_unknown": unknown or {}},
    }]}


def _http(*policies):
    return {"status": 200, "scheme": "http", "headers": [
        ["Content-Type", "text/html"], ["X-Content-Type-Options", "nosniff"],
        ["Content-Security-Policy", "frame-ancestors 'none'"],
        *[["Content-Security-Policy", policy] for policy in policies],
    ]}


def _ssh(**fields):
    return "\n".join(f"{key} {value}" for key, value in {**_SSH, **fields}.items())


class InfrastructureRelease(unittest.TestCase):
    def run_snapshot(self, command, status, snapshot=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot"
            if snapshot is not None:
                path.write_text(snapshot if isinstance(snapshot, str) else json.dumps(snapshot), encoding="utf-8")
            result = subprocess.run([sys.executable, "-B", "-m", "aidefender", command, str(path)], cwd=_ROOT,
                                    capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        if not result.stdout:
            self.assertEqual(status, 2)
            self.assertIn("incomplete", result.stderr)
            return set()
        report = json.loads(result.stdout)
        self.assertEqual(report["incomplete"], status == 2)
        self.assertEqual(bool(report["input_gaps"]), status == 2)
        self.assertEqual(report["finding_count"], len(report["findings"]) - len(report["input_gaps"]))
        return {entry["rule"] for entry in report["findings"]}

    def test_csp_positive_corrected_and_missing_snapshot(self):
        for rule, unsafe, corrected in _CSP_CASES:
            with self.subTest(rule=rule):
                self.assertEqual(self.run_snapshot("http-snapshot", 0, _http(unsafe)), {rule})
                self.assertEqual(self.run_snapshot("http-snapshot", 0, _http(corrected)), set())
        self.assertEqual(self.run_snapshot("http-snapshot", 2), set())
        self.assertEqual(self.run_snapshot("http-snapshot", 2, {"scheme": "http", "status": 200}), set())

    def test_csp_intersects_policies_and_respects_script_contexts(self):
        permissive = "default-src * 'unsafe-inline'; script-src 'unsafe-eval' 'unsafe-inline' *"
        combined = f"{permissive}, script-src 'self'"
        self.assertEqual(self.run_snapshot("http-snapshot", 0, _http(combined)), set())
        self.assertEqual(self.run_snapshot("http-snapshot", 0, _http(permissive, "script-src 'self'")), set())
        self.assertEqual(self.run_snapshot("http-snapshot", 0, _http(
            "script-src 'nonce-c3ludGhldGlj' 'strict-dynamic' 'unsafe-inline' *; script-src-attr 'none'")), set())
        self.assertEqual(self.run_snapshot("http-snapshot", 0, _http(
            "script-src 'self'; script-src-elem 'unsafe-eval' 'self'; script-src *")), set())
        self.assertEqual(self.run_snapshot("http-snapshot", 0, _http("script-src\u00a0*")), set())
        report_only = _http()
        report_only["headers"].append(["Content-Security-Policy-Report-Only", permissive])
        self.assertEqual(self.run_snapshot("http-snapshot", 0, report_only), set())

    def test_ssh_x11_positive_corrected_legacy_and_incomplete(self):
        self.assertEqual(self.run_snapshot("ssh-snapshot", 0, _ssh(x11forwarding="yes", x11uselocalhost="no")),
                         {"SSH-SNAPSHOT-X11-WILDCARD"})
        for fields in ({"x11forwarding": "yes", "x11uselocalhost": "yes"},
                       {"x11forwarding": "no", "x11uselocalhost": "no"},
                       {"x11forwarding": "yes", "x11uselocalhost": "no", "disableforwarding": "yes"},
                       {"disableforwarding": "yes"}):
            with self.subTest(fields=fields):
                self.assertEqual(self.run_snapshot("ssh-snapshot", 0, _ssh(**fields)), set())
        self.assertEqual(self.run_snapshot("ssh-snapshot", 2, _ssh(x11forwarding="yes")), {"SSH-SNAPSHOT-INCOMPLETE"})
        self.assertEqual(self.run_snapshot("ssh-snapshot", 2, _ssh()), {"SSH-SNAPSHOT-INCOMPLETE"})
        self.assertEqual(self.run_snapshot("ssh-snapshot", 2), set())

    def test_container_mount_positive_corrected_and_incomplete(self):
        rule = "CONTAINER-HOST-CREDENTIAL-MOUNT"
        mounts = [{"Type": "bind", "Source": "/home/synthetic/.aws/credentials", "RW": False},
                  {"Type": "bind", "Source": "/etc/ssh/ssh_host_ed25519_key", "RW": True}]
        self.assertEqual(self.run_snapshot("container-snapshot", 1, {**_CONTAINER, "Mounts": mounts}), {rule})
        mounts = [{"Type": "bind", "Source": "/etc/ssh/ssh_host_ed25519_key.pub", "RW": False},
                  {"Type": "bind", "Source": "/home/../.ssh", "RW": False},
                  {"Type": "volume", "Source": "/root/.ssh", "RW": True}]
        self.assertEqual(self.run_snapshot("container-snapshot", 0, {**_CONTAINER, "Mounts": mounts}), set())
        self.assertEqual(self.run_snapshot("container-snapshot", 2, {**_CONTAINER, "Mounts": [{"Type": "bind"}]}),
                         {"CONTAINER-SNAPSHOT-INCOMPLETE"})
        self.assertEqual(self.run_snapshot("container-snapshot", 2), set())

    def test_each_aws_rule_positive_corrected_and_unknown(self):
        resources = {}
        for kind, field, safe, *_ in _AWS_CASES:
            resources.setdefault(kind, {})[field] = safe
        for kind, field, _, insecure, rule, status in _AWS_CASES:
            with self.subTest(rule=rule):
                corrected = resources[kind]
                positive = {**corrected, field: insecure}
                self.assertEqual(self.run_snapshot("terraform-plan", status, _plan(kind, positive)), {rule})
                self.assertEqual(self.run_snapshot("terraform-plan", 0, _plan(kind, corrected)), set())
                self.assertEqual(self.run_snapshot("terraform-plan", 2, _plan(kind, positive, {field: True})),
                                 {"TF-PLAN-UNRESOLVED"})
        self.assertEqual(self.run_snapshot("terraform-plan", 2), set())

    def test_aws_nested_gates_and_incomplete_plan(self):
        for cidrs in ([], ["0.0.0.0/0"]):
            plan = _plan("aws_eks_cluster", {"vpc_config": [{"endpoint_public_access": True, "public_access_cidrs": cidrs}]})
            self.assertEqual(self.run_snapshot("terraform-plan", 1, plan), {"TF-EKS-PUBLIC-ENDPOINT-UNRESTRICTED"})
        change = plan["resource_changes"][0]["change"]
        change["actions"] = ["update"]
        change["after"]["vpc_config"][0]["public_access_cidrs"] = []
        self.assertEqual(self.run_snapshot("terraform-plan", 2, plan), {"TF-PLAN-UNRESOLVED"})
        change["after"]["vpc_config"][0]["public_access_cidrs"] = ["203.0.113.0/24"]
        self.assertEqual(self.run_snapshot("terraform-plan", 0, plan), set())
        change["after_unknown"] = {"vpc_config": [{"public_access_cidrs": [True]}]}
        self.assertEqual(self.run_snapshot("terraform-plan", 2, plan), {"TF-PLAN-UNRESOLVED"})
        change["actions"] = ["no-op"]
        self.assertEqual(self.run_snapshot("terraform-plan", 2, {**plan, "complete": False}), {"TF-PLAN-INCOMPLETE"})
        ec2 = _plan("aws_instance", {"metadata_options": [{"http_endpoint": "disabled", "http_tokens": "optional"}]})
        self.assertEqual(self.run_snapshot("terraform-plan", 0, ec2), set())

    def test_desktop_server_review_consumes_collector_formats(self):
        target = server_check.parse_target("fixture.invalid", "synthetic-origin")
        web = _http("script-src * 'unsafe-eval' 'unsafe-inline'")
        web["scheme"] = "https"
        web["headers"].append(["Strict-Transport-Security", "max-age=3600"])
        ssh = _ssh(x11forwarding="yes", x11uselocalhost="no", kbdinteractiveauthentication="no")
        docker = {**_CONTAINER, "Name": "/worker-fixture", "NetworkSettings": {"Ports": {}},
                  "Mounts": [{"Type": "bind", "Source": "/home/synthetic/.aws/credentials"}]}

        def capture(args, _timeout):
            if args[0] == "node":
                self.assertEqual(args[2], "read-http")
                return 0, json.dumps(web).encode(), b""
            if "sshd -T" in args[-1]:
                return 0, ssh.encode(), b""
            self.assertIn("container inspect", args[-1])
            return 0, b"1\n" + json.dumps(docker).encode(), b""

        with patch.object(server_check, "_tool", side_effect=lambda name: name), patch.object(
                server_check, "_run", side_effect=capture):
            result = server_check.check_server(target)
            self.assertEqual({item.rule for item in result.web.findings}, {rule for rule, *_ in _CSP_CASES})
            self.assertEqual({item.rule for item in result.ssh.findings}, {"SSH-SNAPSHOT-X11-WILDCARD"})
            self.assertEqual({(item.rule, item.path) for item in result.docker.findings},
                             {("CONTAINER-HOST-CREDENTIAL-MOUNT", "worker-fixture")})
            self.assertEqual((result.web.issue, result.ssh.issue, result.docker.issue), (None, None, None))

            web["headers"][3][1] = "script-src 'self'"
            ssh = _ssh(x11forwarding="yes", kbdinteractiveauthentication="no")
            docker["Mounts"] = []
            result = server_check.check_server(target)
        self.assertEqual((result.web.findings, result.docker.findings), ((), ()))
        self.assertEqual(result.ssh.issue, "snapshot_incomplete")
        self.assertEqual({item.rule for item in result.ssh.findings}, {"SSH-SNAPSHOT-INCOMPLETE"})
