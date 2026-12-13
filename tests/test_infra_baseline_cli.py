"""Exercise the infrastructure findings present in a6cdac3 via the offline CLI."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from aidefender.cli import main


_RULES = {
    "http-snapshot": frozenset({
        "HTTP-COOKIE-FOLDED", "HTTP-HSTS-INVALID", "HTTP-HSTS-MISSING", "HTTP-HSTS-REPEATED",
        "HTTP-HSTS-ZERO", "HTTP-HTML-CSP-OMISSION", "HTTP-HTML-FRAME-OMISSION", "HTTP-HTML-FRAME-POLICY",
        "HTTP-HTML-NOSNIFF-OMISSION", "HTTP-SESSION-CACHE-PUBLIC", "HTTP-SESSION-CORS-NULL",
        "HTTP-SESSION-HTTPONLY-MISSING", "HTTP-SESSION-HTTPONLY-REMOVED", "HTTP-SESSION-OVER-HTTP",
        "HTTP-SESSION-SAMESITE-OMISSION", "HTTP-SESSION-SECURE-MISSING",
    }),
    "ssh-contexts": frozenset({
        "SSH-SNAPSHOT-AUTH-LOGGING-OFF", "SSH-SNAPSHOT-EMPTY-PASSWORD", "SSH-SNAPSHOT-EMPTY-PASSWORD-FACTOR",
        "SSH-SNAPSHOT-KEYBOARD-INTERACTIVE-ONLY", "SSH-SNAPSHOT-LEGACY-CIPHER", "SSH-SNAPSHOT-LEGACY-HOST-SIGNATURE",
        "SSH-SNAPSHOT-LEGACY-KEX", "SSH-SNAPSHOT-LEGACY-MAC", "SSH-SNAPSHOT-LEGACY-USER-SIGNATURE",
        "SSH-SNAPSHOT-PASSWORD-ONLY", "SSH-SNAPSHOT-REMOTE-FORWARD", "SSH-SNAPSHOT-ROOT-LOGIN",
        "SSH-SNAPSHOT-STRICT-MODES-OFF", "SSH-SNAPSHOT-USER-ENVIRONMENT",
    }),
    "container-snapshot": frozenset({
        "CONTAINER-ADMINISTRATIVE-USER", "CONTAINER-BROAD-CAPABILITY", "CONTAINER-DAEMON-MOUNT",
        "CONTAINER-HOST-IPC", "CONTAINER-HOST-NETWORK", "CONTAINER-HOST-PID", "CONTAINER-HOST-ROOT-MOUNT",
        "CONTAINER-HOST-USERNS", "CONTAINER-HOST-UTS", "CONTAINER-PRIVILEGED", "CONTAINER-SECURITY-PROFILE-OFF",
        "CONTAINER-SENSITIVE-PORT-PUBLISHED",
    }),
    "workload": frozenset({
        "WORKLOAD-APPARMOR-OFF", "WORKLOAD-CAP-SYS-ADMIN", "WORKLOAD-DROP-ALL-ABSENT", "WORKLOAD-ESCALATION",
        "WORKLOAD-ESCALATION-ABSENT", "WORKLOAD-HOST-IPC", "WORKLOAD-HOST-NETWORK", "WORKLOAD-HOST-PATH",
        "WORKLOAD-HOST-PID", "WORKLOAD-HOST-PORT", "WORKLOAD-HOSTPROCESS", "WORKLOAD-IMAGE-UNPINNED",
        "WORKLOAD-NONROOT-GUARD-ABSENT", "WORKLOAD-PRIVILEGED", "WORKLOAD-READONLY-ROOT-ABSENT",
        "WORKLOAD-READONLY-ROOT-OFF", "WORKLOAD-SECCOMP-ABSENT", "WORKLOAD-SECCOMP-OFF",
        "WORKLOAD-UID-CONFLICT", "WORKLOAD-UID-ROOT",
    }),
    "windows-snapshot": frozenset({
        "WINDOWS-DEFENDER-AV-OFF", "WINDOWS-DEFENDER-OTHER-MODE", "WINDOWS-DEFENDER-REALTIME-OFF",
        "WINDOWS-DEFENDER-SERVICE-OFF", "WINDOWS-FIREWALL-DISABLED", "WINDOWS-FIREWALL-INBOUND-ALLOW",
    }),
    "php-snapshot": frozenset({
        "PHP-DISPLAY-ERRORS", "PHP-DISPLAY-STARTUP-ERRORS", "PHP-ERROR-LOGGING-OFF", "PHP-URL-INCLUDE-ENABLED",
        "PHP-SESSION-STRICT-MODE-OFF", "PHP-SESSION-NONCOOKIE-IDS", "PHP-SESSION-TRANSPARENT-ID",
        "PHP-SESSION-COOKIES-OFF", "PHP-SESSION-COOKIE-SECURE-OFF", "PHP-SESSION-COOKIE-HTTPONLY-OFF",
    }),
    "terraform-plan": frozenset({
        "TF-AWS-RDP-PUBLIC", "TF-AWS-SSH-PUBLIC", "TF-S3-ACCESS-BLOCK-DELETE", "TF-S3-BLOCK-PUBLIC-ACLS-OFF",
        "TF-S3-BLOCK-PUBLIC-POLICY-OFF", "TF-S3-IGNORE-PUBLIC-ACLS-OFF", "TF-S3-PUBLIC-CANNED-ACL",
        "TF-S3-RESTRICT-PUBLIC-BUCKETS-OFF",
    }),
    "ufw-snapshot": frozenset({"UFW-BROAD-ADMIN-ALLOW", "UFW-DEFAULT-INBOUND-ALLOW", "UFW-INACTIVE"}),
}
BASELINE_RULES = frozenset().union(*_RULES.values())


class InfrastructureBaselineCliTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix="aidefender-infra-baseline-")
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)

    def write_fixture(self, name, data):
        path = self.scratch / name
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return str(path)

    def assert_rules(self, command, *snapshots, args=()):
        observed = set()
        for index, snapshot in enumerate(snapshots):
            path = self.write_fixture(f"{command}-{index}", snapshot)
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                main([command, path, *args])
            self.assertEqual(err.getvalue(), "", command)
            observed.update(item["rule"] for item in json.loads(out.getvalue())["findings"])
        self.assertFalse(_RULES[command] - observed, f"{command}: {sorted(_RULES[command] - observed)}")

    def test_baseline_size(self):
        self.assertEqual(len(BASELINE_RULES), 89)

    def test_http(self):
        from test_http_checks import fixture

        cookies = fixture([
            ["Strict-Transport-Security", "max-age=invalid"],
            ["Access-Control-Allow-Origin", "null"], ["Access-Control-Allow-Credentials", "true"],
            ["Cache-Control", "public"], ["Set-Cookie", "sid=sample"],
            ["Set-Cookie", "sid=old; Path=/fixture; Secure; HttpOnly; SameSite=Lax"],
            ["Set-Cookie", "sid=new; Path=/fixture; Secure; SameSite=None"],
            ["Set-Cookie", "first=sample, second=sample"],
        ], cookies=["sid"])
        html = {**fixture([
            ["Content-Type", "text/html"], ["Strict-Transport-Security", "max-age=0"],
            ["Strict-Transport-Security", "max-age=60"],
        ]), "block_embedding": True}
        self.assert_rules("http-snapshot", cookies, html, fixture(), fixture(
            [["Set-Cookie", "sid=sample; Secure; HttpOnly; SameSite=Lax"]], scheme="http", cookies=["sid"],
        ))

    def test_ssh(self):
        from aidefender.ssh_contexts import context_digests
        from test_ssh_snapshot import snapshot

        context = {"id": "first", "user": "fixture", "host": "client.example.invalid", "addr": "192.0.2.10",
                   "laddr": "2001:db8::1", "lport": 22}
        contexts = [context, dict(context, id="second", addr="198.51.100.10")]
        plan = self.write_fixture("ssh-plan", {"checks": [{
            "id": "baseline-ssh", "kind": "ssh-contexts", "threshold": "high", "contexts": contexts,
            "platform": "unix",
        }]})
        digests = context_digests(contexts, "unix")
        data = {"version": 1, "platform": "unix", "contexts": [
            {"id": "first", "digest": digests["first"], "settings": snapshot(
                permitrootlogin="yes", passwordauthentication="yes", permitemptypasswords="yes",
                authenticationmethods="any", kbdinteractiveauthentication="yes", strictmodes="no",
                permituserenvironment="*", disableforwarding="no", gatewayports="yes",
                allowtcpforwarding="remote", permitlisten="any", loglevel="QUIET",
                kexalgorithms="diffie-hellman-group1-sha1", ciphers="3des-cbc", macs="hmac-md5",
                hostkeyalgorithms="ssh-rsa", pubkeyacceptedalgorithms="ssh-dss",
            )},
            {"id": "second", "digest": digests["second"], "settings": snapshot(
                passwordauthentication="yes", permitemptypasswords="yes", kbdinteractiveauthentication="no",
                authenticationmethods="publickey,password",
            )},
        ]}
        self.assert_rules("ssh-contexts", data, args=("--plan", plan, "--check", "baseline-ssh"))

    def test_docker(self):
        from test_container_snapshot import fixture

        data = fixture(Config={"User": "0"}, Mounts=[
            {"Type": "bind", "Source": "/var/run/docker.sock"}, {"Type": "bind", "Source": "/"},
        ], NetworkSettings={"Ports": {"2375/tcp": [{"HostIp": "0.0.0.0", "HostPort": "2375"}]}})
        data["HostConfig"].update(Privileged=True, NetworkMode="host", PidMode="host", IpcMode="host",
                                  UTSMode="host", UsernsMode="host", CapAdd=["SYS_ADMIN"],
                                  SecurityOpt=["seccomp=unconfined"])
        self.assert_rules("container-snapshot", data)

    def test_kubernetes(self):
        from test_workload_snapshot import container, pod

        linux = pod(hostPID=True, hostIPC=True, hostNetwork=True, securityContext={},
                    volumes=[{"name": "fixture", "hostPath": {"path": "/synthetic"}}], containers=[
            container(image="example.invalid/workload:fixture", ports=[{"containerPort": 9000, "hostPort": 9000}],
                      securityContext={
                          "privileged": True, "allowPrivilegeEscalation": True,
                          "capabilities": {"add": ["SYS_ADMIN"]}, "runAsUser": 0, "runAsNonRoot": False,
                          "seccompProfile": {"type": "Unconfined"}, "appArmorProfile": {"type": "Unconfined"},
                          "readOnlyRootFilesystem": False,
                      }),
            container(securityContext={"runAsUser": 0, "runAsNonRoot": True}),
            container(securityContext={}),
        ])
        windows = pod(os={"name": "windows"}, securityContext={"windowsOptions": {"hostProcess": True}},
                      containers=[container(securityContext={})])
        self.assert_rules("workload", linux, windows)

    def test_windows(self):
        firewall = {"policy_store": "ActiveStore", "profiles": [
            {"Name": "Domain", "Enabled": False, "DefaultInboundAction": "Block"},
            {"Name": "Private", "Enabled": True, "DefaultInboundAction": "Allow"},
            {"Name": "Public", "Enabled": True, "DefaultInboundAction": "Block"},
        ]}
        defender = {"AMRunningMode": "Normal", "AMServiceEnabled": False, "AntivirusEnabled": False,
                    "RealTimeProtectionEnabled": False}
        self.assert_rules("windows-snapshot", {"firewall": firewall, "defender": defender},
                          {"firewall": firewall, "defender": {"AMRunningMode": "Passive Mode"}})

    def test_php(self):
        from test_php_snapshot import snapshot

        ini = {"display_errors": "1", "display_startup_errors": "1", "log_errors": "0", "allow_url_include": "1",
               "allow_url_fopen": "1", "session.use_strict_mode": "0", "session.use_only_cookies": "0",
               "session.use_trans_sid": "1", "session.use_cookies": "1", "session.cookie_secure": "0",
               "session.cookie_httponly": "0"}
        self.assert_rules("php-snapshot", snapshot(ini), snapshot({**ini, "session.use_cookies": "0"}))

    def test_terraform(self):
        from test_terraform_plan import change, plan

        data = plan(
            change("aws_security_group", {"ingress": [{"protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}]}),
            change("aws_s3_bucket_public_access_block", {"block_public_acls": False, "ignore_public_acls": False,
                                                        "block_public_policy": False, "restrict_public_buckets": False}),
            change("aws_s3_bucket_public_access_block", None, actions=("delete",)),
            change("aws_s3_bucket_acl", {"acl": "public-read"}),
        )
        self.assert_rules("terraform-plan", data)

    def test_ufw(self):
        from test_ufw_snapshot import _snapshot

        self.assert_rules("ufw-snapshot", "Status: inactive\n",
                          _snapshot("22/tcp                     ALLOW IN    Anywhere\n", incoming="allow"))


if __name__ == "__main__":
    unittest.main()
