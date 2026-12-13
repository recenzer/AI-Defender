import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest

from aidefender.config import scan_config


class InfraStackScanTests(unittest.TestCase):
    def test_cli_finds_new_stack_rules_and_accepts_restricted_configs(self):
        risky = {
            "backend/application-prod.properties": """\
                management.endpoints.web.exposure.include=health,env,heapdump
                management.endpoint.env.show-values=always
                server.error.include-stacktrace=always
            """,
            "gateway/compose.yaml": """\
                services:
                  gateway:
                    image: example.invalid/gateway
                    environment:
                      ASPNETCORE_FORWARDEDHEADERS_ENABLED: "true"
                      MICROSOFT_ASPNETCORE_HTTPOVERRIDES_IGNORE_UNKNOWN_PROXIES_WITHOUT_FOR: "1"
                      ASPNETCORE_ENVIRONMENT: Production
                      ASPNETCORE_CAPTURESTARTUPERRORS: "true"
                      ASPNETCORE_DETAILEDERRORS: "true"
                      Authentication__Schemes__Bearer__RequireHttpsMetadata: "false"
                      Authentication__Schemes__Bearer__MetadataAddress: "http://identity.example.invalid/metadata"
                      NODE_TLS_REJECT_UNAUTHORIZED: 0
                    cap_add:
                    - CAP_SYS_ADMIN
                    security_opt:
                    - seccomp=unconfined
                    ports:
                    - "18432:5432"
            """,
            "gateway/pod.yaml": """\
                apiVersion: v1
                kind: Pod
                metadata:
                  name: fixture
                spec:
                  securityContext:
                    seccompProfile:
                      type: Unconfined
                  containers:
                  - name: frontend
                    image: example.invalid/frontend
                    securityContext:
                      capabilities:
                        add:
                        - SYS_ADMIN
                    env:
                    - value: "0"
                      name: NODE_TLS_REJECT_UNAUTHORIZED
            """,
            "frontend/vite.config.ts": """\
                import { defineConfig } from 'vite';
                export default defineConfig({
                  server: {
                    allowedHosts: true,
                    cors: true,
                    fs: { strict: false, deny: [] },
                  },
                  preview: {
                    allowedHosts: true,
                    cors: true,
                  },
                });
            """,
            "dashboard/next.config.mjs": """\
                export default {
                  images: {
                    dangerouslyAllowLocalIP: true,
                  },
                };
            """,
        }
        restricted = {
            "backend/application-prod.properties": """\
                management.endpoints.web.exposure.include=health
                management.endpoint.env.show-values=never
                server.error.include-stacktrace=never
            """,
            "gateway/compose.yaml": """\
                services:
                  gateway:
                    image: example.invalid/gateway
                    environment:
                      ASPNETCORE_FORWARDEDHEADERS_ENABLED: "false"
                      MICROSOFT_ASPNETCORE_HTTPOVERRIDES_IGNORE_UNKNOWN_PROXIES_WITHOUT_FOR: "0"
                      ASPNETCORE_ENVIRONMENT: Production
                      ASPNETCORE_CAPTURESTARTUPERRORS: "true"
                      ASPNETCORE_DETAILEDERRORS: "false"
                      Authentication__Schemes__Bearer__RequireHttpsMetadata: "true"
                      Authentication__Schemes__Bearer__MetadataAddress: "https://identity.example.invalid/metadata"
                      NODE_TLS_REJECT_UNAUTHORIZED: 1
                    cap_drop:
                    - CAP_SYS_ADMIN
                    security_opt:
                    - no-new-privileges=true
                    ports:
                    - "127.0.0.1:18432:5432"
            """,
            "gateway/pod.yaml": """\
                apiVersion: v1
                kind: Pod
                metadata:
                  name: fixture
                spec:
                  securityContext:
                    seccompProfile:
                      type: RuntimeDefault
                  containers:
                  - name: frontend
                    image: example.invalid/frontend
                    securityContext:
                      capabilities:
                        add:
                        - NET_BIND_SERVICE
                        drop:
                        - SYS_ADMIN
                    env:
                    - name: NODE_TLS_REJECT_UNAUTHORIZED
                      value: "1"
            """,
            "frontend/vite.config.ts": """\
                import { defineConfig } from 'vite';
                export default defineConfig({
                  server: {
                    allowedHosts: ['dev.example.invalid'],
                    cors: { origin: 'https://dev.example.invalid' },
                    fs: { strict: true },
                  },
                  preview: {
                    allowedHosts: ['preview.example.invalid'],
                    cors: false,
                  },
                });
            """,
            "dashboard/next.config.mjs": """\
                export default {
                  images: {
                    dangerouslyAllowLocalIP: false,
                  },
                };
            """,
        }
        expected = {
            ("backend/application-prod.properties", 1, "CFG-SPRING-ACTUATOR-HTTP-EXPOSURE"),
            ("backend/application-prod.properties", 2, "CFG-SPRING-ACTUATOR-UNSANITIZED-VALUES"),
            ("backend/application-prod.properties", 3, "CFG-SPRING-ERROR-STACKTRACE-EXPOSED"),
            ("gateway/compose.yaml", 5, "CFG-ASPNET-UNRESTRICTED-FORWARDED-HEADERS"),
            ("gateway/compose.yaml", 6, "CFG-ASPNET-LEGACY-UNKNOWN-PROXIES"),
            ("gateway/compose.yaml", 9, "CFG-ASPNET-PRODUCTION-STARTUP-DETAILS"),
            ("gateway/compose.yaml", 10, "CFG-ASPNET-HTTP-JWT-METADATA"),
            ("gateway/compose.yaml", 12, "CFG-NODE-TLS-VERIFICATION-DISABLED"),
            ("gateway/compose.yaml", 14, "CFG-COMPOSE-SYS-ADMIN"),
            ("gateway/compose.yaml", 16, "CFG-COMPOSE-SECCOMP-OFF"),
            ("gateway/compose.yaml", 18, "CFG-COMPOSE-SENSITIVE-PORT-PUBLISHED"),
            ("gateway/pod.yaml", 8, "CFG-KUBE-SECCOMP-OFF"),
            ("gateway/pod.yaml", 15, "CFG-KUBE-SYS-ADMIN"),
            ("gateway/pod.yaml", 17, "CFG-NODE-TLS-VERIFICATION-DISABLED"),
            ("frontend/vite.config.ts", 4, "SRC.VITE.ALLOWED_HOSTS_ALL"),
            ("frontend/vite.config.ts", 5, "SRC.VITE.CORS_ALL_ORIGINS"),
            ("frontend/vite.config.ts", 6, "SRC.VITE.FS_STRICT_DISABLED"),
            ("frontend/vite.config.ts", 6, "SRC.VITE.FS_DENY_EMPTY"),
            ("frontend/vite.config.ts", 9, "SRC.VITE.ALLOWED_HOSTS_ALL"),
            ("frontend/vite.config.ts", 10, "SRC.VITE.CORS_ALL_ORIGINS"),
            ("dashboard/next.config.mjs", 3, "SRC.NEXT.IMAGE_LOCAL_IP_ENABLED"),
        }
        with TemporaryDirectory() as temporary:
            project = Path(temporary)
            command = [sys.executable, "-B", "-m", "aidefender", "scan", temporary, "--format", "json", "--strict"]
            for fixture, exit_code, findings in ((risky, 1, expected), (restricted, 0, set())):
                with self.subTest(exit_code=exit_code):
                    for relative, content in fixture.items():
                        file = project / relative
                        file.parent.mkdir(parents=True, exist_ok=True)
                        file.write_text(dedent(content), encoding="utf-8")
                    run = subprocess.run(command, capture_output=True, check=False, text=True, timeout=30)
                    self.assertEqual(run.returncode, exit_code, run.stderr)
                    report = json.loads(run.stdout)
                    self.assertEqual(report["scanned"], len(fixture))
                    self.assertNotIn("identity.example.invalid", run.stdout)
                    self.assertCountEqual([(item["path"], item["line"], item["rule"]) for item in report["findings"]], findings)

    def test_compose_distinguishes_published_sensitive_ports_from_local_and_dynamic_entries(self):
        manifest = dedent("""\
            services:
              fixture:
                image: example.invalid/fixture
                ports:
                - "18432:5432"
                - "5432"
                - "33060-33061:3306-3307"
                - "[::]:16379:6379"
                - "127.0.0.1:26379:6379"
                - "[::1]:16379:6379"
                - "::1:16380:6379"
                - "5432:8080"
                - "18000-18010:27017"
                - "18432:5432/udp"
                - "${HOST_IP}:16379:6379"
                - "16379:${CONTAINER_PORT}"
                - "99999:6379"
                - "1:5432-5433"
                - target: 6379
                  published: "36379"
                  host_ip: 127.0.0.1
                - target: 6379
                  host_ip: "${HOST_IP}"
                - target: 6379
                  published: "${HOST_PORT}"
                - target: 6379
                  published: "46379"
                  host_ip: 192.0.2.10
                - host_ip: "::"
                  target: 2375
                expose:
                - "5432"
              host-fixture:
                network_mode: host
                ports:
                - "6379"
            x-ports:
            - "5432"
            """)
        findings = scan_config("compose.yaml", manifest)
        self.assertEqual([(item.line, item.severity) for item in findings
                          if item.rule == "CFG-COMPOSE-SENSITIVE-PORT-PUBLISHED"], [
                          (5, "medium"), (6, "medium"), (7, "medium"), (8, "medium"), (13, "medium"),
                          (26, "medium"), (30, "high"),
        ])

    def test_compose_tls_flag_requires_literal_container_environment(self):
        manifest = dedent("""\
            services:
              explicit-list:
                environment:
                - "NODE_TLS_REJECT_UNAUTHORIZED=0"
              overridden:
                environment:
                - NODE_TLS_REJECT_UNAUTHORIZED=0
                - NODE_TLS_REJECT_UNAUTHORIZED=1
              unresolved:
                environment:
                - NODE_TLS_REJECT_UNAUTHORIZED=${VERIFY_TLS:-0}
                command:
                - NODE_TLS_REJECT_UNAUTHORIZED=0
                build:
                  args:
                    NODE_TLS_REJECT_UNAUTHORIZED: 0
            x-fixture:
              environment:
                NODE_TLS_REJECT_UNAUTHORIZED: 0
              cap_add:
              - SYS_ADMIN
              security_opt:
              - seccomp:unconfined
            """)
        findings = scan_config("compose.yaml", manifest)
        self.assertEqual([(item.rule, item.line) for item in findings], [
            ("CFG-NODE-TLS-VERIFICATION-DISABLED", 4),
        ])

    def test_kubernetes_pairs_container_env_and_ignores_unresolved_or_other_scopes(self):
        manifest = dedent("""\
            apiVersion: v1
            kind: ConfigMap
            data:
              NODE_TLS_REJECT_UNAUTHORIZED: "0"
            ---
            apiVersion: v1
            kind: Pod
            metadata:
              name: fixture
            spec:
              containers:
              - name: frontend
                image: example.invalid/frontend
                env:
                - name: NODE_TLS_REJECT_UNAUTHORIZED
                  valueFrom:
                    configMapKeyRef:
                      name: configuration
                      key: verify
                - name: OTHER_FLAG
                  value: "0"
              - name: numeric
                image: example.invalid/frontend
                env:
                - name: NODE_TLS_REJECT_UNAUTHORIZED
                  value: 0
              - name: enabled
                image: example.invalid/frontend
                env:
                - name: NODE_TLS_REJECT_UNAUTHORIZED
                  value: "1"
              initContainers:
              - name: fixture
                image: example.invalid/frontend
                env:
                - name: NODE_TLS_REJECT_UNAUTHORIZED
                  value: '0'
            """)
        findings = scan_config("manifests/workload.yaml", manifest)
        self.assertEqual([(item.rule, item.line) for item in findings], [
            ("CFG-NODE-TLS-VERIFICATION-DISABLED", 37),
        ])
