import json
import unittest

from aidefender.container_snapshot import check_container_snapshot


def fixture(**changes):
    return {"Platform": "linux", "Config": {"User": "1000:1000"}, "Mounts": [],
            "HostConfig": {"Privileged": False, "NetworkMode": "bridge", "PidMode": "", "IpcMode": "private",
                           "UTSMode": "", "UsernsMode": "", "CapAdd": None, "SecurityOpt": None}, **changes}


class DockerSnapshot(unittest.TestCase):
    def test_selected_isolation_fields_can_be_captured(self):
        self.assertEqual(check_container_snapshot([fixture()]), [])

    def test_selected_host_rights_are_high_and_values_are_not_repeated(self):
        baseline = fixture()
        baseline["HostConfig"].update(Privileged=True, PidMode="host", CapAdd=["CAP_SYS_ADMIN"],
                                      SecurityOpt=["seccomp=unconfined"])
        baseline["Config"]["Env"] = ["PRIVATE_FIXTURE=omitted"]
        results = check_container_snapshot(baseline)
        self.assertEqual({item.rule for item in results}, {"CONTAINER-PRIVILEGED", "CONTAINER-HOST-PID",
                         "CONTAINER-BROAD-CAPABILITY", "CONTAINER-SECURITY-PROFILE-OFF"})
        self.assertNotIn("PRIVATE_FIXTURE", json.dumps([item.message for item in results]))
        self.assertTrue(all(item.severity == "high" for item in results))

    def test_conventional_docker_socket_still_warns_when_mount_is_read_only(self):
        snapshot = fixture(Mounts=[{"Type": "bind", "Source": "/var/run/docker.sock", "RW": False},
                                   {"Type": "bind", "Source": "/", "RW": False}])
        self.assertEqual({x.rule for x in check_container_snapshot(snapshot)},
                         {"CONTAINER-DAEMON-MOUNT", "CONTAINER-HOST-ROOT-MOUNT"})

    def test_missing_fields_do_not_establish_a_safe_container(self):
        baseline = fixture(Platform=None, Config={"User": ""})
        self.assertEqual([x.rule for x in check_container_snapshot(baseline)], ["CONTAINER-SNAPSHOT-INCOMPLETE"])

    def test_published_sensitive_ports_are_checked_by_container_port(self):
        snapshot = fixture(NetworkSettings={"Ports": {
            "5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "30432"},
                         {"HostIp": "::", "HostPort": "30432"}],
            "2375/tcp": [{"HostIp": "::", "HostPort": ""}],
        }})
        findings = check_container_snapshot(snapshot)
        self.assertEqual([item.rule for item in findings], ["CONTAINER-SENSITIVE-PORT-PUBLISHED"] * 2)
        self.assertEqual([item.severity for item in findings], ["medium", "high"])
        summaries = [item.message for item in findings]
        self.assertIn("5432/tcp", summaries[0])
        self.assertIn("2375/tcp", summaries[1])
        self.assertNotIn("30432", json.dumps(summaries))
        self.assertNotIn("0.0.0.0", json.dumps(summaries))

    def test_loopback_and_unpublished_ports_do_not_warn(self):
        snapshot = fixture(NetworkSettings={"Ports": {
            "5432/tcp": [{"HostIp": "127.0.0.2", "HostPort": "5432"},
                         {"HostIp": "::1", "HostPort": "5432"}],
            "2375/tcp": None,
            "443/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5432"}],
        }})
        self.assertEqual(check_container_snapshot(snapshot), [])
        self.assertEqual(check_container_snapshot(fixture(NetworkSettings={"Ports": None})), [])

    def test_malformed_effective_port_fields_are_incomplete_with_findings_preserved(self):
        snapshot = fixture(NetworkSettings={"Ports": {
            "not-a-port": [],
            "5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5432"},
                         {"HostIp": "unresolved", "HostPort": "5432"},
                         {"HostIp": "", "HostPort": "5432"},
                         {"HostIp": "127.0.0.1", "HostPort": ""},
                         {"HostIp": "::", "HostPort": "65536"}],
        }})
        self.assertEqual([item.rule for item in check_container_snapshot(snapshot)],
                         ["CONTAINER-SENSITIVE-PORT-PUBLISHED", "CONTAINER-SNAPSHOT-INCOMPLETE"])
        for network in ({}, None, {"Ports": []}):
            with self.subTest(network=network):
                self.assertEqual([item.rule for item in check_container_snapshot(fixture(NetworkSettings=network))],
                                 ["CONTAINER-SNAPSHOT-INCOMPLETE"])
