import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest

from aidefender.config import scan_config
from aidefender.source import scan_source


class WebStackScanTests(unittest.TestCase):
    def test_scanner_cli_reports_twelve_rules_and_passes_after_remediation(self):
        vulnerable = {
            "backend/settings.py": '''\
                INSTALLED_APPS = ["django.contrib.sessions"]
                DEBUG = True
                ALLOWED_HOSTS = ["*"]
                SECRET_KEY = "django-test-fixture"
                SESSION_COOKIE_SECURE = False
                CSRF_COOKIE_SECURE = False
            ''',
            "api.py": '''\
                from fastapi import FastAPI as Application
                app = Application(debug=True)
            ''',
            "service/app.ts": '''\
                import createSession from "express-session";
                app.use(createSession({
                    secret: [process.env.SESSION_KEY, "express-test-fixture"],
                    cookie: { secure: false, httpOnly: false },
                }));
            ''',
            "php/.env": "APP_ENV=production\nAPP_DEBUG=true\n",
            "php/.user.ini": "display_errors=On\nsession.cookie_httponly=Off\n",
        }
        fixed = {
            "backend/settings.py": '''\
                import os
                INSTALLED_APPS = ["django.contrib.sessions"]
                DEBUG = False
                ALLOWED_HOSTS = ["example.invalid"]
                SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
                SESSION_COOKIE_SECURE = True
                CSRF_COOKIE_SECURE = True
            ''',
            "api.py": "from fastapi import FastAPI\napp = FastAPI(debug=False)\n",
            "service/app.ts": '''\
                import createSession from "express-session";
                app.use(createSession({ secret: process.env.SESSION_KEY, cookie: { secure: true, httpOnly: true } }));
            ''',
            "php/.env": "APP_ENV=production\nAPP_DEBUG=false\n",
            "php/.user.ini": "display_errors=Off\nsession.cookie_httponly=On\n",
        }
        expected = {
            "SRC.DJANGO.DEBUG", "SRC.DJANGO.WILDCARD_HOSTS", "SRC.DJANGO.LITERAL_SECRET_KEY",
            "SRC.DJANGO.SESSION_COOKIE_INSECURE", "SRC.DJANGO.CSRF_COOKIE_INSECURE", "SRC.PY.ASGI_DEBUG",
            "SRC.JS.SESSION_LITERAL_SECRET", "SRC.JS.SESSION_COOKIE_INSECURE", "SRC.JS.SESSION_COOKIE_JS_READABLE",
            "CFG-DOTENV-PRODUCTION-DEBUG", "CFG-PHP-DISPLAY-ERRORS", "CFG-PHP-SESSION-COOKIE-JS-READABLE",
        }
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            command = [sys.executable, "-B", "-m", "aidefender", "scan", temporary, "--format", "json", "--strict"]
            for fixture, exit_code, rules in [(vulnerable, 1, expected), (fixed, 0, set())]:
                with self.subTest(exit_code=exit_code):
                    for relative, content in fixture.items():
                        file = root / relative
                        file.parent.mkdir(parents=True, exist_ok=True)
                        file.write_text(dedent(content), encoding="utf-8")
                    result = subprocess.run(command, capture_output=True, check=False, text=True, timeout=30)
                    self.assertEqual(result.returncode, exit_code, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertEqual(report["scanned"], len(fixture))
                    self.assertCountEqual([item["rule"] for item in report["findings"]], rules)
                    self.assertNotIn("test-fixture", result.stdout)

    def test_django_production_overlay_and_literal_overrides(self):
        path = "backend/settings/production.py"
        findings = scan_source(path, "from .base import *\nDEBUG = True\n")
        self.assertEqual([(item.rule, item.severity, item.line) for item in findings], [("SRC.DJANGO.DEBUG", "high", 2)])
        self.assertFalse(scan_source(path, "from .base import *\nDEBUG=True\nfrom .safe import DEBUG\n"))
        self.assertFalse(scan_source(path, "from .base import *\nDEBUG=True\nDEBUG=False\n"))
        self.assertFalse(scan_source("settings.py", "DEBUG=True\n"))
        self.assertFalse(scan_source("backend/settings/development.py", "INSTALLED_APPS=['django.contrib.sessions']\nDEBUG=True\n"))
        self.assertFalse(scan_source("app.py", "def FastAPI(**kwargs): pass\napp = FastAPI(debug=True)\n"))

    def test_express_checks_known_module_and_final_cookie_fields(self):
        session = "app.use(session({ secret: 'sample', cookie: { secure: false, httpOnly: false } }));"
        sample = "const session = require('express-session')\n" + session
        self.assertEqual(len(scan_source("app.cjs", sample)), 3)
        for sample in (
            "const require = loader; const session = require('express-session'); " + session,
            "const session = require('express-session') ? alternate : other; " + session,
            "import session from 'different'; " + session,
            "import session from 'express-session'; const route = session => " + session,
            "import session from 'express-session'; function route(session, setup=" + session[:-1] + ") {}",
            "import session from 'express-session'; const doc = `${`" + session + "`}`;",
            "import session from 'express-session'; app.use(session({secret:'sample', cookie:{secure:false,...policy},...options}));",
            "import session from 'express-session'; app.use(session({cookie:{secure:false, secure:true, httpOnly: condition}}));",
        ):
            with self.subTest(sample=sample):
                self.assertFalse(scan_source("app.js", sample))

    def test_php_checks_distinguish_quotes_overrides_and_local_environment(self):
        self.assertFalse(scan_config(".env", "APP_ENV=local\nAPP_DEBUG=true\n"))
        self.assertFalse(scan_config(".env", 'APP_ENV=production\nNOTE="line\nAPP_DEBUG=true\n"\n'))
        report = scan_config(".env.production", 'NOTE="one\ntwo"\nAPP_ENV="production"\nAPP_DEBUG=\'true\' # enabled\n')
        self.assertEqual([(item.rule, item.line) for item in report], [("CFG-DOTENV-PRODUCTION-DEBUG", 4)])
        report = scan_config(".user.ini", 'error_prepend_string="\ndisplay_errors = On\n"\n'
                                              'display_errors = On\nDISPLAY_ERRORS = Off\nsession.cookie_httponly =\n')
        self.assertEqual([(item.rule, item.line) for item in report], [
            ("CFG-PHP-DISPLAY-ERRORS", 4), ("CFG-PHP-SESSION-COOKIE-JS-READABLE", 6),
        ])
        self.assertFalse(scan_config("php.ini", "[PATH=/development]\ndisplay_errors=On\n[PHP]\ndisplay_errors=Off\n"))


if __name__ == "__main__":
    unittest.main()
