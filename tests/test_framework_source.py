import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest


class FrameworkSourceScanTests(unittest.TestCase):
    def scan(self, files):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, contents in files.items():
                file = root / name
                file.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(contents, bytes):
                    file.write_bytes(contents)
                else:
                    file.write_text(dedent(contents), encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-B", "-m", "aidefender", "scan", temporary, "--strict", "--format", "json"],
                capture_output=True, check=False, text=True, timeout=30,
            )

    def test_default_scan_reports_thirteen_framework_rules_and_passes_after_remediation(self):
        vulnerable = {
            "backend/settings.py": '''\
                INSTALLED_APPS = ["django.contrib.auth"]
                PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]
                FILE_UPLOAD_PERMISSIONS = 0o666
                TEMPLATES = [{
                    "BACKEND": "django.template.backends.django.DjangoTemplates",
                    "OPTIONS": {"autoescape": False},
                }]
                AUTH_PASSWORD_VALIDATORS = []
            ''',
            "flask_app.py": '''\
                from flask import Flask as Application
                app = Application(__name__)
                app.config["SESSION_COOKIE_HTTPONLY"] = False
                app.secret_key = "synthetic-session-fixture"
                app.config.update(WTF_CSRF_ENABLED=False)
            ''',
            "asgi_app.py": '''\
                from fastapi import FastAPI
                from fastapi.middleware.cors import CORSMiddleware
                from starlette.middleware.trustedhost import TrustedHostMiddleware
                from uvicorn import run as serve
                api = FastAPI()
                api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
                api.add_middleware(middleware_class=TrustedHostMiddleware, allowed_hosts=["*"])
                serve(api, forwarded_allow_ips="*")
            ''',
            "tokens.py": '''\
                import jwt as tokens
                from jwt import decode_complete
                tokens.decode(token, key, algorithms=["HS256"], options={"verify_signature": False})
                decode_complete(token, key, ["HS256"], {"verify_exp": False})
                tokens.encode(claims, b"synthetic-signing-fixture")
            ''',
        }
        fixed = {
            "backend/settings.py": '''\
                INSTALLED_APPS = ["django.contrib.auth"]
                PASSWORD_HASHERS = [
                    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
                    "django.contrib.auth.hashers.MD5PasswordHasher",
                ]
                FILE_UPLOAD_PERMISSIONS = 0o640
                TEMPLATES = [{
                    "BACKEND": "django.template.backends.django.DjangoTemplates",
                    "OPTIONS": {"autoescape": True},
                }]
                AUTH_PASSWORD_VALIDATORS = [
                    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
                    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
                ]
            ''',
            "flask_app.py": '''\
                from os import environ
                from flask import Flask as Application
                app = Application(__name__)
                app.config["SESSION_COOKIE_HTTPONLY"] = True
                app.secret_key = environ["SESSION_KEY"]
                app.config.update(WTF_CSRF_ENABLED=True)
            ''',
            "asgi_app.py": '''\
                from fastapi import FastAPI
                from fastapi.middleware.cors import CORSMiddleware
                from starlette.middleware.trustedhost import TrustedHostMiddleware
                from uvicorn import run as serve
                api = FastAPI()
                api.add_middleware(CORSMiddleware, allow_origins=["https://app.example.invalid"], allow_credentials=True)
                api.add_middleware(middleware_class=TrustedHostMiddleware, allowed_hosts=["api.example.invalid"])
                serve(api, forwarded_allow_ips="127.0.0.1")
            ''',
            "tokens.py": '''\
                import jwt as tokens
                from jwt import decode_complete
                tokens.decode(token, key, algorithms=["HS256"], options={"require": ["exp"]})
                decode_complete(token, key, ["HS256"], {"verify_exp": True})
                tokens.encode(claims, signing_key)
            ''',
        }
        expected = {
            ("backend/settings.py", 2, "SRC.DJANGO.MD5_PRIMARY_HASHER"),
            ("backend/settings.py", 3, "SRC.DJANGO.UPLOAD_WORLD_WRITABLE"),
            ("backend/settings.py", 6, "SRC.DJANGO.TEMPLATE_AUTOESCAPE_OFF"),
            ("backend/settings.py", 8, "SRC.DJANGO.PASSWORD_VALIDATORS_EMPTY"),
            ("flask_app.py", 3, "SRC.PY.SESSION_COOKIE_JS_READABLE"),
            ("flask_app.py", 4, "SRC.PY.SESSION_LITERAL_SECRET"),
            ("flask_app.py", 5, "SRC.FLASK.CSRF_DISABLED"),
            ("asgi_app.py", 6, "SRC.PY.CORS_CREDENTIALS_ALL"),
            ("asgi_app.py", 7, "SRC.ASGI.HOST_CHECK_WILDCARD"),
            ("asgi_app.py", 8, "SRC.UVICORN.ALL_PROXIES_TRUSTED"),
            ("tokens.py", 3, "SRC.PYJWT.SIGNATURE_DISABLED"),
            ("tokens.py", 4, "SRC.PYJWT.EXPIRATION_DISABLED"),
            ("tokens.py", 5, "SRC.PYJWT.LITERAL_SIGNING_KEY"),
        }
        for fixture, exit_code, expected_findings in ((vulnerable, 1, expected), (fixed, 0, set())):
            with self.subTest(exit_code=exit_code):
                result = self.scan(fixture)
                self.assertEqual(result.returncode, exit_code, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["scanned"], len(fixture))
                self.assertEqual(report["input_gaps"], [])
                self.assertCountEqual(
                    [(item["path"], item["line"], item["rule"]) for item in report["findings"]],
                    expected_findings,
                )
                self.assertTrue(all(item["remediation"] for item in report["findings"]))
                self.assertNotIn("synthetic-session-fixture", result.stdout)
                self.assertNotIn("synthetic-signing-fixture", result.stdout)

        # Losing one source file must not erase the evidence from the other frameworks.
        for unavailable in vulnerable:
            with self.subTest(unavailable=unavailable):
                result = self.scan({**vulnerable, unavailable: b"\xff"})
                self.assertEqual(result.returncode, 2, result.stderr)
                report = json.loads(result.stdout)
                self.assertTrue(report["incomplete"])
                self.assertEqual([(gap["path"], gap["rule"]) for gap in report["input_gaps"]],
                                 [(unavailable, "SCAN.INPUT.ENCODING")])
                self.assertCountEqual(
                    [(item["path"], item["line"], item["rule"]) for item in report["findings"]],
                    [item for item in expected if item[0] != unavailable],
                )

    def test_supported_framework_forms_and_unknown_values(self):
        result = self.scan({
            "django/settings/production.py": '''\
                from .base import *
                MIDDLEWARE = ["corsheaders.middleware.CorsMiddleware"]
                CORS_ALLOW_ALL_ORIGINS = True
                CORS_ALLOW_CREDENTIALS = True
                SESSION_COOKIE_HTTPONLY: bool = False
                AUTH_PASSWORD_VALIDATORS = ()
                AUTH_PASSWORD_VALIDATORS = configured_validators
                TEMPLATES = [{"BACKEND": "thirdparty.TextBackend", "OPTIONS": {"autoescape": False}}]
            ''',
            "flask_app.py": '''\
                from flask.app import Flask
                app = Flask(__name__)
                app.config.update({"SESSION_COOKIE_HTTPONLY": False}, SESSION_COOKIE_HTTPONLY=True)
                app.config.update({"WTF_CSRF_ENABLED": False}, **runtime_config)
                app.config.update({"SECRET_KEY": "synthetic-session-fixture"})
            ''',
            "asgi_app.py": '''\
                from starlette.middleware import Middleware
                from starlette.middleware.cors import CORSMiddleware as Origins
                from starlette.middleware.sessions import SessionMiddleware as Sessions
                from starlette.middleware.trustedhost import TrustedHostMiddleware
                from uvicorn import Config
                Middleware(Sessions, secret_key="synthetic-session-fixture")
                Origins(app, allow_origin_regex=".*", allow_credentials=True)
                TrustedHostMiddleware(app, ["*.example.invalid"])
                Config(app, forwarded_allow_ips=["*"], proxy_headers=False)
                Config(app, forwarded_allow_ips="*", **runtime_config)
                Config(app, forwarded_allow_ips=["*"])
            ''',
            "tokens.py": '''\
                import jwt
                jwt.decode(token, options={"verify_signature": False, **runtime_options})
                jwt.decode(token, options={"verify_exp": False, "verify_exp": True})
                jwt.decode(token, options={**runtime_options, "verify_exp": False})

                def review(jwt):
                    jwt.decode(token, options={"verify_signature": False})
            ''',
        })
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertCountEqual(
            [(item["path"], item["line"], item["rule"]) for item in report["findings"]],
            [
                ("django/settings/production.py", 3, "SRC.DJANGO.CORS_ALLOW_ALL"),
                ("django/settings/production.py", 4, "SRC.PY.CORS_CREDENTIALS_ALL"),
                ("django/settings/production.py", 5, "SRC.PY.SESSION_COOKIE_JS_READABLE"),
                ("flask_app.py", 5, "SRC.PY.SESSION_LITERAL_SECRET"),
                ("asgi_app.py", 6, "SRC.PY.SESSION_LITERAL_SECRET"),
                ("asgi_app.py", 7, "SRC.PY.CORS_CREDENTIALS_ALL"),
                ("asgi_app.py", 11, "SRC.UVICORN.ALL_PROXIES_TRUSTED"),
                ("tokens.py", 4, "SRC.PYJWT.EXPIRATION_DISABLED"),
            ],
        )

    def test_flask_from_mapping_and_adjacent_boolean_overrides(self):
        fixtures = (
            ('''\
                from flask import Flask
                app = Flask(__name__)
                app.config.from_mapping({"SESSION_COOKIE_HTTPONLY": False}, WTF_CSRF_ENABLED=False)
                app.config.from_mapping(SECRET_KEY="synthetic-mapping-key")
                app.config["SESSION_COOKIE_HTTPONLY"] = False
                app.config["SESSION_COOKIE_HTTPONLY"] = True
                app.config["WTF_CSRF_ENABLED"] = False
                app.config["WTF_CSRF_ENABLED"] = True
                app.config["SECRET_KEY"] = "synthetic-assignment-key"
                app.config["SECRET_KEY"] = runtime_key
            ''', 1, [
                (3, "SRC.PY.SESSION_COOKIE_JS_READABLE"),
                (3, "SRC.FLASK.CSRF_DISABLED"),
                (4, "SRC.PY.SESSION_LITERAL_SECRET"),
                (9, "SRC.PY.SESSION_LITERAL_SECRET"),
            ]),
            ('''\
                from flask import Flask
                app = Flask(__name__)
                app.config.from_mapping({"SESSION_COOKIE_HTTPONLY": False}, SESSION_COOKIE_HTTPONLY=True)
                app.config.from_mapping(WTF_CSRF_ENABLED=True, SECRET_KEY=runtime_key)
                app.config["SESSION_COOKIE_HTTPONLY"] = False
                app.config["SESSION_COOKIE_HTTPONLY"] = True
                app.config["WTF_CSRF_ENABLED"] = False
                app.config["WTF_CSRF_ENABLED"] = True
            ''', 0, []),
            ('''\
                from flask import Flask
                app = Flask(__name__)
                app.config["WTF_CSRF_ENABLED"] = False
                observe(app)
                app.config["WTF_CSRF_ENABLED"] = True
            ''', 1, [(3, "SRC.FLASK.CSRF_DISABLED")]),
        )
        for contents, code, findings in fixtures:
            with self.subTest(findings=findings):
                result = self.scan({"flask_app.py": contents})
                self.assertEqual(result.returncode, code, result.stderr)
                report = json.loads(result.stdout)
                self.assertCountEqual([(item["line"], item["rule"]) for item in report["findings"]], findings)
                self.assertEqual(report["input_gaps"], [])
                self.assertNotIn("synthetic-mapping-key", result.stdout)
                self.assertNotIn("synthetic-assignment-key", result.stdout)

    def test_strict_scan_reports_malformed_python_without_echoing_source(self):
        result = self.scan({"app.py": 'import jwt\ninvalid "synthetic-parser-marker"\n'})
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["findings"], [])
        gap, = report["input_gaps"]
        self.assertEqual((gap["rule"], gap["path"], gap["line"]), ("SCAN.INPUT.INCOMPLETE", "app.py", 2))
        self.assertTrue(gap["remediation"])
        self.assertNotIn("synthetic-parser-marker", result.stdout)

    def test_strict_scan_fails_when_python_input_is_unavailable(self):
        result = self.scan({"app.py": "import jwt\n".encode("utf-16")})
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["scanned"], 0)
        self.assertEqual(report["unread_content"], 1)
        self.assertEqual(report["findings"], [])
