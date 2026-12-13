"""Exercise the orchestrator with harmless HTTPS and host snapshots."""

from dataclasses import replace
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from aidefender import server_check


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ServerCheckTests(unittest.TestCase):
    def test_domain_and_alternate_ssh_target(self):
        target = server_check.parse_target("EXAMPLE.com", "deploy@origin.example.com")
        self.assertEqual((target.web, target.ssh), ("https://example.com/", "deploy@origin.example.com"))
        self.assertEqual(server_check.parse_target("https://example.com/health").web, "https://example.com/health")
        target = server_check.parse_target("192.0.2.1")
        self.assertEqual((target.web, target.ssh), (None, "192.0.2.1"))

    def test_termius_ssh_host_and_port_formats(self):
        for value, destination, port in (
            ("deploy@server.example.com:2222", "deploy@server.example.com", 2222),
            ("deploy@192.0.2.4:2222", "deploy@192.0.2.4", 2222),
            ("deploy@[2001:db8::4]:2222", "deploy@2001:db8::4", 2222),
            ("deploy@2001:db8::4", "deploy@2001:db8::4", None),
            ("origin", "origin", None),
        ):
            with self.subTest(value=value):
                result = server_check.parse_target("example.com", value)
                self.assertEqual((result.ssh, result.ssh_port), (destination, port))

    def test_rejects_addresses_or_ssh_arguments_outside_the_form(self):
        for address, ssh in (
            ("https://example.com/?token=fixture", ""), ("https://name@example.com", ""),
            ("https://example.com/a/../b", ""), ("https://example.com:8443", ""),
            ("http://example.com", ""), ("example.com\\path", ""),
            ("example.com", "-oProxyCommand=fixture"), ("example.com", "user@host;fixture"),
            ("example.com", "user@host:0"), ("example.com", "user@host:65536"),
            ("example.com", "user@host:22 -F file"), ("example.com", "user@[2001:db8::1]:"),
        ):
            with self.subTest(address=address, ssh=ssh), self.assertRaises(ValueError):
                server_check.parse_target(address, ssh)

    def test_reports_website_ssh_and_running_docker_independently(self):
        web = json.loads((EXAMPLES / "http-snapshot.json").read_bytes())
        web["headers"] = []
        ssh = (EXAMPLES / "ssh-snapshot.txt").read_bytes().replace(b"permitrootlogin no", b"permitrootlogin yes")
        if b"kbdinteractiveauthentication" not in ssh:
            ssh += b"\nkbdinteractiveauthentication no\n"
        docker_snapshot = json.loads((EXAMPLES / "container-snapshot.json").read_bytes())
        docker = docker_snapshot[0] if isinstance(docker_snapshot, list) else docker_snapshot
        docker["HostConfig"]["Privileged"] = True
        docker["Name"] = "/worker-fixture"
        docker["NetworkSettings"]["Ports"]["5432/tcp"] = [{"HostIp": "0.0.0.0", "HostPort": "15432"}]

        def capture(args, timeout):
            self.assertLessEqual(timeout, 10)
            if args[0] == "node":
                self.assertEqual(args[2], "read-http")
                route = json.loads(Path(args[3]).read_bytes())["routes"][0]
                self.assertEqual(route["url"], "https://example.com/")
                return 0, json.dumps(web).encode(), b""
            self.assertIn("BatchMode=yes", args)
            self.assertIn("StrictHostKeyChecking=yes", args)
            self.assertEqual(args[-5:-1], ["-p", "2222", "--", "origin"])
            if "sshd -T" in args[-1]:
                return 0, ssh, b""
            self.assertIn("container inspect", args[-1])
            self.assertIn(".NetworkSettings.Ports", args[-1])
            self.assertNotIn(".Config.Env", args[-1])
            return 0, b"1\n" + json.dumps(docker).encode(), b""

        with patch.object(server_check, "_tool", side_effect=lambda name: name), patch.object(server_check, "_run", side_effect=capture):
            result = server_check.check_server(server_check.parse_target("example.com", "origin:2222"))
        self.assertIsNone(result.web.issue)
        self.assertIn("HTTP-HSTS-MISSING", {item.rule for item in result.web.findings})
        self.assertIn("SSH-SNAPSHOT-ROOT-LOGIN", {item.rule for item in result.ssh.findings})
        self.assertEqual((result.docker.containers, result.docker.issue), (1, None))
        self.assertIn(("CONTAINER-PRIVILEGED", "worker-fixture"), {(item.rule, item.path) for item in result.docker.findings})
        self.assertIn(("CONTAINER-SENSITIVE-PORT-PUBLISHED", "worker-fixture"),
                      {(item.rule, item.path) for item in result.docker.findings})

    def test_unknown_ssh_key_and_empty_docker_are_explicit(self):
        with patch.object(server_check, "_tool", return_value="ssh"), patch.object(
                server_check, "_run", return_value=(255, b"", b"Host key verification failed.\n")):
            result = server_check.check_server(server_check.parse_target("192.0.2.1"))
        self.assertEqual((result.web.issue, result.ssh.issue, result.docker.issue), ("web_domain", "ssh_host_key", "ssh_host_key"))
        with patch.object(server_check, "_remote", return_value=(0, b"0\n", None)):
            self.assertEqual(server_check._inspect_docker("origin"), server_check.Check(containers=0))
        with patch.object(server_check, "_remote", return_value=(0, b"1\n", None)):
            self.assertEqual(server_check._inspect_docker("origin").issue, "docker_snapshot")

    def test_explicit_docker_opt_out_keeps_the_other_checks(self):
        target = replace(server_check.parse_target("example.com", "origin"), include_docker=False)
        with patch.object(server_check, "_inspect_web", return_value=server_check.Check()) as web, patch.object(
                server_check, "_inspect_ssh", return_value=server_check.Check()) as ssh, patch.object(
                server_check, "_inspect_docker") as docker:
            result = server_check.check_server(target)
        web.assert_called_once_with("https://example.com/")
        ssh.assert_called_once_with("origin", None, None)
        docker.assert_not_called()
        self.assertEqual(result, server_check.ServerReport(server_check.Check(), server_check.Check()))

    def test_explicit_identity_is_passed_only_to_openssh_without_opening_it(self):
        with TemporaryDirectory() as temp:
            key = Path(temp, "key fixture")
            key.write_text("harmless fixture", encoding="utf-8")
            target = replace(server_check.parse_target("192.0.2.1", "user@192.0.2.1:2222"), identity_file=key)
            with patch.object(server_check, "_tool", return_value="ssh"), patch.object(
                    server_check, "_run", return_value=(255, b"", b"Permission denied (publickey).")) as run:
                result = server_check.check_server(target)
                self.assertEqual((result.ssh.issue, result.docker.issue), ("ssh_login", "ssh_login"))
                self.assertEqual(run.call_count, 2)
                for call in run.call_args_list:
                    args, _ = call.args
                    self.assertIn("IdentitiesOnly=yes", args)
                    self.assertEqual(args[-7:-1], ["-i", str(key), "-p", "2222", "--", "user@192.0.2.1"])
                    self.assertNotIn("harmless fixture", args)
            key.unlink()
            with patch.object(server_check, "_tool", return_value="ssh"), patch.object(server_check, "_run") as run:
                result = server_check.check_server(target)
                self.assertEqual((result.ssh.issue, result.docker.issue), ("ssh_identity", "ssh_identity"))
                run.assert_not_called()

    def test_identity_rejects_public_keys_and_non_files(self):
        with TemporaryDirectory() as temp:
            public = Path(temp, "fixture.pub")
            public.write_text("public fixture", encoding="utf-8")
            for path in (public, Path(temp), Path("relative-key")):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    server_check.validate_identity_file(path)

    def test_local_capture_bounds_output_and_time(self):
        with patch.object(server_check, "_MAX_OUTPUT", 1024):
            with self.assertRaisesRegex(server_check._CaptureError, "large_response"):
                server_check._run([sys.executable, "-c", "print('a' * 8192)"], 5)
        with self.assertRaisesRegex(server_check._CaptureError, "timeout"):
            server_check._run([sys.executable, "-c", "import time; time.sleep(2)"], 0.1)
