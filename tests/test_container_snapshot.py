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
