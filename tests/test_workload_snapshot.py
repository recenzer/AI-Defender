"""Offline Kubernetes API object fixtures for workload review."""

import copy
import unittest

from aidefender.workload_snapshot import check_workload_snapshot


_PIN = "example.invalid/workload:fixture@sha256:" + "a" * 64


def container(**updates):
    return {
        "name": "fixture-container", "image": _PIN,
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
            "readOnlyRootFilesystem": True,
        }, **updates,
    }


def pod(**updates):
    return {"apiVersion": "v1", "kind": "Pod", "spec": {
        "os": {"name": "linux"},
        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [container()], **updates,
    }}


def rules(snapshot):
    return {(item.rule, item.severity, item.line) for item in check_workload_snapshot(snapshot)}


class WorkloadChecks(unittest.TestCase):
    def test_pod_settings_inherited_by_apps_init_and_ephemeral_containers(self):
        fixture = pod(initContainers=[container()], ephemeralContainers=[container()])
        self.assertEqual(check_workload_snapshot(fixture), [])

    def test_container_values_override_inherited_values_including_zero_and_false(self):
        base = container()["securityContext"]
        fixture = pod(containers=[container(securityContext={
            **base, "runAsUser": 0, "runAsNonRoot": False, "seccompProfile": {"type": "Unconfined"},
            "appArmorProfile": {"type": "Unconfined"},
        })])
        self.assertEqual(rules(fixture), {
            ("WORKLOAD-UID-ROOT", "high", 1), ("WORKLOAD-SECCOMP-OFF", "high", 1),
            ("WORKLOAD-APPARMOR-OFF", "medium", 1),
        })

    def test_explicit_nonroot_conflict_is_not_reported_as_running_root(self):
        ctx = {**container()["securityContext"], "runAsUser": 0}
        self.assertEqual(rules(pod(containers=[container(securityContext=ctx)])), {
            ("WORKLOAD-UID-CONFLICT", "medium", 1),
        })

    def test_explicit_null_inherits_pod_setting(self):
        ctx = {**container()["securityContext"], "seccompProfile": None, "runAsUser": None, "runAsNonRoot": None}
        self.assertEqual(check_workload_snapshot(pod(containers=[container(securityContext=ctx)])), [])

    def test_omissions_not_reported_as_explicit_insecure_settings(self):
        fixture = pod(securityContext={}, containers=[container(securityContext={})])
        self.assertEqual(rules(fixture), {
            ("WORKLOAD-DROP-ALL-ABSENT", "low", 1), ("WORKLOAD-NONROOT-GUARD-ABSENT", "low", 1),
            ("WORKLOAD-SECCOMP-ABSENT", "low", 1), ("WORKLOAD-ESCALATION-ABSENT", "low", 1),
            ("WORKLOAD-READONLY-ROOT-ABSENT", "low", 1),
        })

    def test_explicit_writable_root_differs_from_an_unset_filesystem_policy(self):
        ctx = {**container()["securityContext"], "readOnlyRootFilesystem": False}
        self.assertEqual(rules(pod(containers=[container(securityContext=ctx)])), {
            ("WORKLOAD-READONLY-ROOT-OFF", "medium", 1),
        })

    def test_evaluates_host_access_and_ephemeral_high_privileges(self):
        fixture = pod(hostPID=True, hostIPC=True, hostNetwork=True,
                      volumes=[{"name": "sensitive-fixture", "hostPath": {"path": "/synthetic/path-that-must-not-leak"}}],
                      containers=[container(ports=[{"containerPort": 9000, "hostPort": 9000}])],
                      initContainers=[container()], ephemeralContainers=[container(securityContext={
                          **container()["securityContext"], "privileged": True,
                          "capabilities": {"drop": ["ALL"], "add": ["SYS_ADMIN"]},
                      })])
        findings = check_workload_snapshot(fixture)
        self.assertEqual({(item.rule, item.severity, item.line) for item in findings}, {
            ("WORKLOAD-HOST-PID", "high", 1), ("WORKLOAD-HOST-IPC", "high", 1),
            ("WORKLOAD-HOST-NETWORK", "high", 1), ("WORKLOAD-HOST-PATH", "high", 1),
            ("WORKLOAD-HOST-PORT", "medium", 1), ("WORKLOAD-PRIVILEGED", "high", 3),
            ("WORKLOAD-CAP-SYS-ADMIN", "high", 3),
        })
        self.assertTrue(all(item.path == "workload-snapshot" for item in findings))
        self.assertNotIn("path-that-must-not-leak", repr(findings))
        self.assertNotIn("fixture-container", repr(findings))

    def test_windows_hostprocess_is_inherited_and_linux_omissions_are_skipped(self):
        fixture = pod(os={"name": "windows"}, securityContext={"windowsOptions": {"hostProcess": True}},
                      containers=[container(securityContext={}), container(securityContext={"windowsOptions": {"hostProcess": False}})])
        self.assertEqual(rules(fixture), {("WORKLOAD-HOSTPROCESS", "high", 1)})

    def test_workload_spec_and_digest_policy(self):
        spec = pod(containers=[container(image="example.invalid/workload:secret-looking-fixture-tag")])["spec"]
        deployment = {"kind": "Deployment", "apiVersion": "apps/v1", "spec": {"template": {"spec": spec}}}
        cronjob = {"kind": "CronJob", "apiVersion": "batch/v1",
                   "spec": {"jobTemplate": {"spec": {"template": {"spec": spec}}}}}
        for fixture in (deployment, cronjob):
            self.assertEqual(rules(fixture), {("WORKLOAD-IMAGE-UNPINNED", "low", 1)})
            self.assertNotIn("secret-looking-fixture-tag", repr(check_workload_snapshot(fixture)))

    def test_bad_shape_raises_generic_error(self):
        unsupported = {"kind": "Secret", "apiVersion": "v1", "data": {"fixture": "secret-marker"}}
        for fixture in (unsupported, pod(containers=[]), pod(containers=[{}]), pod(hostNetwork="true"),
                        pod(securityContext={"runAsUser": True}), pod(securityContext={"seccompProfile": {}}),
                        pod(securityContext={"seccompProfile": {"type": "Localhost"}}),
                        pod(volumes=[{"hostPath": {}}]), pod(os={"name": ["secret-marker"]})):
            with self.assertRaises(ValueError) as error:
                check_workload_snapshot(copy.deepcopy(fixture))
            self.assertNotIn("secret-marker", str(error.exception))


if __name__ == "__main__":
    unittest.main()
