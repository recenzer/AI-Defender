"""Verify the a6cdac3 project-scan inventory through the CLI."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest

from aidefender.cli import main


BASELINE_RULES = frozenset("""
    AGENT.CLAUDE.BROAD_BASH
    AGENT.CLAUDE.BROAD_POWERSHELL
    AGENT.CLAUDE.STARTUP_COMMAND
    AGENT.CODEX.UNSANDBOXED_NO_APPROVAL
    AGENT.OPENCODE.BROAD_SHELL
    CFG-ASPNET-HTTP-JWT-METADATA
    CFG-ASPNET-LEGACY-UNKNOWN-PROXIES
    CFG-ASPNET-PRODUCTION-STARTUP-DETAILS
    CFG-ASPNET-UNRESTRICTED-FORWARDED-HEADERS
    CFG-COMPOSE-DOCKER-SOCKET
    CFG-COMPOSE-HOST-NAMESPACE
    CFG-COMPOSE-PRIVILEGED
    CFG-COMPOSE-SECCOMP-OFF
    CFG-COMPOSE-SENSITIVE-PORT-PUBLISHED
    CFG-COMPOSE-SYS-ADMIN
    CFG-DOCKER-BUILD-UNSANDBOXED
    CFG-DOCKER-DAEMON-TCP-WITHOUT-CLIENT-TLS
    CFG-DOCKER-EXPLICIT-ROOT
    CFG-DOTENV-PRODUCTION-DEBUG
    CFG-GHA-MUTABLE-ACTION
    CFG-GHA-WRITE-ALL
    CFG-KUBE-ESCALATION
    CFG-KUBE-HOST-NAMESPACE
    CFG-KUBE-HOST-PATH
    CFG-KUBE-PRIVILEGED
    CFG-KUBE-SECCOMP-OFF
    CFG-KUBE-SYS-ADMIN
    CFG-NODE-TLS-VERIFICATION-DISABLED
    CFG-PHP-DISPLAY-ERRORS
    CFG-PHP-SESSION-COOKIE-JS-READABLE
    CFG-PHP-URL-INCLUDE-ENABLED
    CFG-SPRING-ACTUATOR-HTTP-EXPOSURE
    CFG-SPRING-ACTUATOR-UNSANITIZED-VALUES
    CFG-SPRING-ERROR-STACKTRACE-EXPOSED
    CFG-SSH-EMPTY-PASSWORD
    CFG-SSH-ROOT-LOGIN
    CFG-SSH-STRICT-MODES-OFF
    secret.credential-in-path
    secret.github-token
    secret.gitlab-token
    secret.npm-token
    secret.private-key
    secret.slack-token
    secret.stripe-live-key
    SRC.C.UNBOUNDED_READ
    SRC.DJANGO.CSRF_COOKIE_INSECURE
    SRC.DJANGO.DEBUG
    SRC.DJANGO.LITERAL_SECRET_KEY
    SRC.DJANGO.SESSION_COOKIE_INSECURE
    SRC.DJANGO.WILDCARD_HOSTS
    SRC.JS.SESSION_COOKIE_INSECURE
    SRC.JS.SESSION_COOKIE_JS_READABLE
    SRC.JS.SESSION_LITERAL_SECRET
    SRC.NEXT.IMAGE_LOCAL_IP_ENABLED
    SRC.PY.ASGI_DEBUG
    SRC.PY.DYNAMIC_CODE
    SRC.PY.HTTP_INPUT_IN_SQL
    SRC.PY.INTERACTIVE_DEBUG
    SRC.PY.SHELL
    SRC.PY.TEMPFILE_RACE
    SRC.PY.UNSAFE_DESERIALIZE
    SRC.PY.UNSAFE_YAML
    SRC.TLS.VERIFICATION_DISABLED
    SRC.VITE.ALLOWED_HOSTS_ALL
    SRC.VITE.CORS_ALL_ORIGINS
    SRC.VITE.FS_DENY_EMPTY
    SRC.VITE.FS_STRICT_DISABLED
""".split())


class BaselineScanCliTests(unittest.TestCase):
    def test_changed_files_scope_keeps_findings_on_selected_paths_and_full_coverage(self):
        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            project = work / "project"
            changed = "changed folder/.npmrc"
            for name in (".npmrc", changed):
                config = project / name
                config.parent.mkdir(parents=True, exist_ok=True)
                config.write_text("strict-ssl=false\n", encoding="utf-8")
            manifest = work / "paths"
            manifest.write_bytes(changed.encode("utf-8") + b"\0")
            output = StringIO()
            with redirect_stdout(output):
                status = main(["scan", str(project), "--strict", "--changed-files", str(manifest),
                               "--format", "json"])
        self.assertEqual(status, 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["scope"], {"mode": "changed-files", "selected_paths": 1, "uninspected_paths": 0})
        self.assertEqual(report["scanned"], 2)
        self.assertEqual([item["path"] for item in report["findings"]], [changed])
        self.assertFalse(report["incomplete"])

    def test_changed_files_counts_a_checked_build_output(self):
        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            project = work / "project"
            (project / "dist").mkdir(parents=True)
            (project / "main.py").write_text("answer = 42\n", encoding="utf-8")
            (project / "dist" / "release.txt").write_text("Generated text\n", encoding="utf-8")
            manifest = work / "paths"
            for path, code, uninspected in (("dist/release.txt", 0, 0), ("dist/broken.tar", 2, 1)):
                with self.subTest(path=path):
                    if code == 2:
                        (project / path).write_bytes(b"not an archive")
                    manifest.write_bytes(path.encode("utf-8") + b"\0")
                    output = StringIO()
                    with redirect_stdout(output):
                        status = main(["scan", str(project), "--strict", "--changed-files", str(manifest),
                                       "--format", "json"])
                    report = json.loads(output.getvalue())
                    self.assertEqual(status, code)
                    self.assertEqual(report["scope"]["uninspected_paths"], uninspected)

    def test_strict_changed_files_reports_an_uninspected_binary(self):
        with TemporaryDirectory() as temporary:
            work = Path(temporary)
            project = work / "project"
            project.mkdir()
            (project / "unchanged.py").write_text("answer = 42\n", encoding="utf-8")
            (project / "changed.bin").write_bytes(b"\0binary")
            manifest = work / "paths"
            manifest.write_bytes(b"changed.bin\0")
            output = StringIO()
            with redirect_stdout(output):
                status = main(["scan", str(project), "--strict", "--changed-files", str(manifest),
                               "--format", "json"])
        self.assertEqual(status, 2)
        report = json.loads(output.getvalue())
        self.assertTrue(report["incomplete"])
        self.assertEqual(report["scope"]["uninspected_paths"], 1)
        self.assertEqual(report["input_gaps"][0]["rule"], "SCAN.INPUT.SCOPE")

    def test_strict_scan_returns_every_baseline_rule_as_a_finding(self):
        # Repeated letters match the formats while keeping all credential samples synthetic.
        markers = (
            "-----BEGIN " + "PRIVATE KEY-----",
            "ghp_" + "Z" * 36,
            "glpat-" + "Z" * 20,
            "npm_" + "Z" * 36,
            "xoxb-fake-" + "Z" * 24,
            "sk_live_" + "Z" * 24,
        )
        files = {
            # Fixture contents are scanned as text. No fixture program or service is run.
            "source/app.py": '''\
                import pickle
                import requests
                import sqlite3
                import subprocess
                import tempfile
                import yaml
                from fastapi import FastAPI
                from flask import Flask, request

                def example():
                    app = Flask(__name__)
                    api = FastAPI(debug=True)
                    db = sqlite3.connect(":memory:")
                    db.execute("SELECT label FROM fixture ORDER BY " + request.args["sort"])
                    pickle.loads(data)
                    requests.get("https://example.invalid", verify=False)
                    subprocess.run("echo fixture", shell=True)
                    tempfile.mktemp()
                    yaml.load(data, yaml.UnsafeLoader)
                    eval(expression)
                    app.run(debug=True)
            ''',
            "source/input.c": "void example(char *buffer) { gets(buffer); }\n",
            "source/settings.py": '''\
                INSTALLED_APPS = ["django.contrib.sessions"]
                DEBUG = True
                ALLOWED_HOSTS = ["*"]
                SECRET_KEY = "fixture-django-signing-marker"
                SESSION_COOKIE_SECURE = False
                CSRF_COOKIE_SECURE = False
            ''',
            "web/app.js": '''\
                import session from "express-session";
                app.use(session({
                    secret: "fixture-express-signing-marker",
                    cookie: { secure: false, httpOnly: false },
                }));
            ''',
            "web/vite.config.ts": '''\
                import { defineConfig } from "vite";
                export default defineConfig({
                    server: { allowedHosts: true, cors: true, fs: { strict: false, deny: [] } },
                });
            ''',
            "dashboard/next.config.mjs": "export default { images: { dangerouslyAllowLocalIP: true } };\n",
            "service/compose.yaml": '''\
                services:
                  fixture:
                    image: example.invalid/fixture
                    privileged: true
                    pid: host
                    volumes:
                    - /var/run/docker.sock:/tmp/runtime.sock:ro
                    cap_add:
                    - CAP_SYS_ADMIN
                    security_opt:
                    - seccomp=unconfined
                    ports:
                    - "18432:5432"
                    environment:
                      ASPNETCORE_FORWARDEDHEADERS_ENABLED: "true"
                      MICROSOFT_ASPNETCORE_HTTPOVERRIDES_IGNORE_UNKNOWN_PROXIES_WITHOUT_FOR: "1"
                      ASPNETCORE_ENVIRONMENT: Production
                      ASPNETCORE_CAPTURESTARTUPERRORS: "true"
                      ASPNETCORE_DETAILEDERRORS: "true"
                      Authentication__Schemes__Bearer__RequireHttpsMetadata: "false"
                      Authentication__Schemes__Bearer__MetadataAddress: "http://identity.example.invalid/metadata"
                      NODE_TLS_REJECT_UNAUTHORIZED: 0
            ''',
            "service/pod.yaml": '''\
                apiVersion: v1
                kind: Pod
                spec:
                  hostPID: true
                  containers:
                  - name: fixture
                    image: example.invalid/fixture
                    securityContext:
                      privileged: true
                      allowPrivilegeEscalation: true
                      seccompProfile:
                        type: Unconfined
                      capabilities:
                        add:
                        - SYS_ADMIN
                  volumes:
                  - name: fixture
                    hostPath:
                      path: /fixture
            ''',
            "service/Dockerfile": "FROM scratch\nUSER root\nRUN --security=insecure echo fixture\n",
            "service/docker/daemon.json": '{"hosts": ["tcp://192.0.2.10:2375"]}',
            "service/application-prod.properties": '''\
                management.endpoints.web.exposure.include=health,env,heapdump
                management.endpoint.env.show-values=always
                server.error.include-stacktrace=always
            ''',
            "service/.env": "APP_ENV=production\nAPP_DEBUG=true\n",
            "service/php.ini": (
                "display_errors=On\nsession.cookie_httponly=Off\nallow_url_fopen=On\nallow_url_include=On\n"
            ),
            "service/sshd_config": "PermitRootLogin yes\nPermitEmptyPasswords yes\nStrictModes no\n",
            ".github/workflows/fixture.yml": '''\
                name: fixture
                permissions: write-all
                jobs:
                  fixture:
                    runs-on: ubuntu-latest
                    steps:
                    - uses: example/fixture@v1
            ''',
            ".codex/config.toml": 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n',
            ".claude/settings.json": json.dumps({
                "permissions": {"allow": ["Bash(*)", "PowerShell"]},
                "hooks": {
                    "SessionStart": [{"hooks": [{"type": "command", "command": "echo fixture"}]}],
                },
            }),
            "opencode.json": '{"permissions": [{"action": "shell", "resource": "*", "effect": "allow"}]}',
            "markers.txt": "\n".join(markers),
            f"marker-{markers[1]}.txt": "Ordinary fixture text.\n",
        }
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for relative, content in files.items():
                file = root / relative
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(dedent(content), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                status = main(["scan", str(root), "--strict", "--format", "json"])

        report = json.loads(output.getvalue())
        self.assertEqual(status, 1)
        self.assertEqual(report["scanned"], len(files))
        self.assertEqual(report.get("input_gaps", []), [])
        self.assertEqual(len(BASELINE_RULES), 67)
        actual = {finding["rule"] for finding in report["findings"]}
        self.assertEqual(BASELINE_RULES - actual, set())
        self.assertTrue(all(marker not in output.getvalue() for marker in markers))
