"""Exercise defensive configuration checks against synthetic fixtures."""

import unittest

from aidefender.config import scan_config


class ConfigChecks(unittest.TestCase):
    def test_compose_uses_service_paths_and_literal_settings(self):
        text = """services:
  example:
    privileged: true # explanation
    pid: host
    volumes:
    - '/var/run/docker.sock:/tmp/runtime.sock:ro'
    - type: bind
      source: /run/docker.sock
      target: /tmp/daemon.sock
    networks:
      privileged: true
    command: |
      privileged: true
      pid: host
x-settings:
  privileged: true
"""
        self.assertEqual(
            [(finding.rule, finding.line) for finding in scan_config("compose.yaml", text)],
            [("CFG-COMPOSE-PRIVILEGED", 3), ("CFG-COMPOSE-HOST-NAMESPACE", 4),
             ("CFG-COMPOSE-DOCKER-SOCKET", 6), ("CFG-COMPOSE-DOCKER-SOCKET", 8)],
        )

    def test_kubernetes_reads_indentless_sequences_and_workload_documents(self):
        text = """apiVersion: v1
kind: ConfigMap
data:
  example: |
    apiVersion: v1
    kind: Pod
    spec:
      hostPID: true
---
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      hostPID: true
      containers:
      - name: service
        securityContext:
          privileged: true
          allowPrivilegeEscalation: true
          seccompProfile:
            type: Unconfined
      volumes:
      - name: system
        hostPath:
          path: /host
"""
        self.assertEqual(
            [(finding.rule, finding.line) for finding in scan_config("manifests/sample.yml", text)],
            [("CFG-KUBE-HOST-NAMESPACE", 15), ("CFG-KUBE-PRIVILEGED", 19),
             ("CFG-KUBE-ESCALATION", 20), ("CFG-KUBE-SECCOMP-OFF", 22),
             ("CFG-KUBE-HOST-PATH", 26)],
        )

    def test_workflow_ignores_local_actions_and_pinned_remotes(self):
        sha = "1" * 40
        digest = "2" * 64
        text = f"""name: example
permissions: write-all
jobs:
  ordinary:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/example@v1
      - uses: actions/example@{sha}
      - uses: ./actions/local
      - uses: docker://example/image@sha256:{digest}
      - run: |
          example:
            uses: actions/example@latest
  reuse:
    uses: owner/source/.github/workflows/publish.yml@release
    permissions: read-all
"""
        self.assertEqual(
            [(finding.rule, finding.line) for finding in scan_config(".github\\workflows\\test.yml", text)],
            [("CFG-GHA-WRITE-ALL", 2), ("CFG-GHA-MUTABLE-ACTION", 7), ("CFG-GHA-MUTABLE-ACTION", 15)],
        )

    def test_dockerfile_skips_build_users_and_heredoc(self):
        text = """FROM base AS build
USER root
RUN <<EOF
USER root
RUN --security=insecure echo fixture
EOF
FROM output
USER 0:0
RUN --mount=type=cache,target=/tmp --security=insecure \\
    echo fixture
"""
        self.assertEqual(
            [(finding.rule, finding.line) for finding in scan_config("Dockerfile", text)],
            [("CFG-DOCKER-BUILD-UNSANDBOXED", 9), ("CFG-DOCKER-EXPLICIT-ROOT", 8)],
        )
        self.assertFalse(scan_config("Dockerfile.dev", "FROM base AS a\nUSER root\nFROM base\nUSER 1000\n"))

    def test_sshd_checks_first_explicit_global_setting(self):
        text = """PermitRootLogin no
PermitRootLogin yes
PermitEmptyPasswords = yes
StrictModes no
Match user example
    PermitRootLogin yes
"""
        self.assertEqual(
            [(finding.rule, finding.line) for finding in scan_config("etc/sshd_config", text)],
            [("CFG-SSH-EMPTY-PASSWORD", 3), ("CFG-SSH-STRICT-MODES-OFF", 4)],
        )

    def test_yaml_unsupported_structures_are_opaque(self):
        text = """services:
  first: {privileged: true}
  second: &anchored
    privileged: true
  third:
    <<: *anchored
    privileged: false
    command: >-
      privileged: true
  fourth:
    privileged: true
"""
        self.assertEqual(
            [(finding.rule, finding.line) for finding in scan_config("compose.yaml", text)],
            [("CFG-COMPOSE-PRIVILEGED", 11)],
        )

    def test_unrelated_yaml_does_not_match(self):
        text = "apiVersion: custom.example/v1\nkind: Pod\nspec:\n  hostPID: true\n"
        self.assertFalse(scan_config("custom.yaml", text))


if __name__ == "__main__":
    unittest.main()
