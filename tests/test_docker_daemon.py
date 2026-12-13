import json
import unittest

from aidefender.config import scan_config
from aidefender.docker_daemon import scan_docker_daemon


RULE = "CFG-DOCKER-DAEMON-TCP-WITHOUT-CLIENT-TLS"


class DockerDaemonSettings(unittest.TestCase):
    def test_literal_remote_listeners_without_client_verification(self):
        for path, config in (
            ("etc/docker/daemon.json", {"hosts": ["tcp://0.0.0.0:2375"]}),
            ("home/service/.config/docker/daemon.json", {"hosts": ["tcp://[::]:2376"], "tlsverify": False}),
            (r"ProgramData\docker\config\daemon.json", {"hosts": ["tcp://192.0.2.10"], "tls": False}),
            ("deployment/daemon.json", {"hosts": ["tcp://[2001:db8::1]:2376"], "tls": True, "tlsverify": False}),
            ("daemon.json", {"hosts": ["unix:///var/run/docker.sock", "tcp://192.0.2.10:2375"]}),
        ):
            with self.subTest(path=path, config=config):
                results = scan_config(path, json.dumps(config))
                self.assertEqual([(result.rule, result.severity, result.path) for result in results],
                                 [(RULE, "high", path)])
                self.assertNotIn("192.0.2.10", results[0].message)

    def test_local_and_client_verified_listeners_are_not_flagged(self):
        for hosts, flags in (
            (["unix:///var/run/docker.sock", "npipe:////./pipe/docker_engine"], {}),
            (["tcp://localhost:2375", "tcp://127.1.0.1:2375", "tcp://[::1]:2375"], {}),
            (["tcp://[::ffff:127.0.0.1]:2375", "tcp://:2375"], {}),
            (["tcp://192.0.2.10:2376"], {"tlsverify": True}),
            (["tcp://192.0.2.10:2376"], {"tls": True}),
            (["tcp://192.0.2.10:2376"], {"tls": False, "tlsverify": True}),
        ):
            with self.subTest(hosts=hosts, flags=flags):
                self.assertEqual(scan_docker_daemon("docker/daemon.json", json.dumps({"hosts": hosts, **flags})), [])

    def test_unrelated_or_unsupported_inputs_do_not_establish_a_finding(self):
        for path, content in (
            ("app/daemon.json", '{"hosts":["tcp://192.0.2.10:8000"]}'),
            ("docker/config.json", '{"hosts":["tcp://192.0.2.10:2375"],"tlsverify":false}'),
            ("docker/daemon.json", '{"hosts":["tcp://daemon.example.com:2375"]}'),
            ("docker/daemon.json", '{"hosts":["tcp://192.0.2.10:65536"]}'),
            ("docker/daemon.json", '{"hosts":["tcp://192.0.2.10:2375"],"tlsverify":"false"}'),
            ("docker/daemon.json", '{"hosts":['),
        ):
            with self.subTest(path=path, content=content):
                self.assertEqual(scan_docker_daemon(path, content), [])
