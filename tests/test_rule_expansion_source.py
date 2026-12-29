"""Paired default CLI fixtures for expanded source and framework checks."""

import unittest

from release_fixtures import check_pair, scan_text


_PYTHON_CASES = (
    ("TAR_EXTRACTION_UNFILTERED", "import tarfile as tar\n",
     "with tar.open(archive) as bundle:\n    bundle.extractall(target, filter='fully_trusted')",
     "with tar.open(archive) as bundle:\n    bundle.extractall(target, filter='data')"),
    ("UMASK_WORLD_WRITE_ALLOWED", "from os import umask as set_mask\n",
     "set_mask(0o000)", "set_mask(0o027)"),
    ("FILE_WORLD_WRITABLE", "import os\n", "os.chmod(path, 0o666)", "os.chmod(path, 0o640)"),
    ("XML_EXTERNAL_ENTITIES", "from lxml.etree import XMLParser\n",
     "XMLParser(resolve_entities=True)", "XMLParser(resolve_entities='internal')"),
    ("XML_NETWORK_REFERENCES", "from lxml.etree import XMLParser\n",
     "XMLParser(load_dtd=True, no_network=False)", "XMLParser(load_dtd=True, no_network=True)"),
    ("XML_PARSE_LIMITS_OFF", "import lxml.etree as tree\n",
     "tree.ETCompatXMLParser(huge_tree=True)", "tree.ETCompatXMLParser(huge_tree=False)"),
    ("SSH_UNKNOWN_HOST_KEY_ACCEPTED", "import paramiko as ssh\nclient = ssh.SSHClient()\n",
     "client.set_missing_host_key_policy(ssh.WarningPolicy())",
     "client.set_missing_host_key_policy(ssh.RejectPolicy())"),
    ("TLS_SESSION_KEYS_LOGGED", "from ssl import SSLContext, PROTOCOL_TLS_CLIENT\nctx = SSLContext(PROTOCOL_TLS_CLIENT)\n",
     "ctx.keylog_filename: str = 'tls-debug.log'", "ctx.keylog_filename = None"),
    ("TLS_LEGACY_VERSION", "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n",
     "ctx.minimum_version = ssl.TLSVersion.TLSv1", "ctx.minimum_version = ssl.TLSVersion.TLSv1_2"),
    ("HTTP_AUTH_CLEARTEXT", "import requests as client\n",
     "client.get('http://service.example.invalid', headers={'Authorization': credentials})",
     "client.get('https://service.example.invalid', headers={'Authorization': credentials})"),
    ("HTTP_PROTOCOL_TRACE", "from http.client import HTTPSConnection\nconnection = HTTPSConnection(host)\n",
     "connection.set_debuglevel(1)", "connection.set_debuglevel(0)"),
    ("FTP_PASSWORD_IN_CLEARTEXT", "import ftplib\n",
     "ftplib.FTP(host).login(user, password)", "ftplib.FTP_TLS(host).login(user, password)"),
    ("SMTP_PROTOCOL_TRACE", "from smtplib import SMTP_SSL\n",
     "with SMTP_SSL(host) as client:\n    client.set_debuglevel(1)",
     "with SMTP_SSL(host) as client:\n    client.set_debuglevel(0)"),
    ("SQLITE_NATIVE_EXTENSIONS_ON", "import sqlite3\n",
     "sqlite3.connect(path).enable_load_extension(True)", "sqlite3.connect(path).enable_load_extension(False)"),
    ("JINJA_AUTOESCAPE_OFF", "from jinja2 import Environment, select_autoescape\n",
     "Environment(autoescape=False)", "Environment(autoescape=select_autoescape())"),
    ("FILE_SERVER_WILDCARD_BIND", "import http.server as http\n",
     "http.ThreadingHTTPServer(('', port), http.SimpleHTTPRequestHandler)",
     "http.ThreadingHTTPServer(('127.0.0.1', port), http.SimpleHTTPRequestHandler)"),
    ("LOGGING_LISTENER_UNVERIFIED", "import logging.config as logs\n",
     "logs.listen(verify=None)", "logs.listen(verify=authenticate_config)"),
    ("MYSQL_LOCAL_INFILE_ON", "import mysql.connector as mysql\n",
     "mysql.connect(allow_local_infile=True)", "mysql.connect(allow_local_infile=False)"),
    ("AIOHTTP_BODY_LIMIT_OFF", "from aiohttp import web\n",
     "web.Application(client_max_size=0)", "web.Application(client_max_size=1048576)"),
    ("FILESYSTEM_ROOT_EXPORTED", "from werkzeug.middleware.shared_data import SharedDataMiddleware\n",
     "SharedDataMiddleware(app, {'/files': '/'})", "SharedDataMiddleware(app, {'/files': '/srv/public'})"),
)

_FLASK_CASES = (
    ("SESSION_COOKIE_INSECURE", "SESSION_COOKIE_SECURE", "False", "True"),
    ("SESSION_COOKIE_CROSS_SITE", "SESSION_COOKIE_SAMESITE", "'None'", "'Lax'"),
    ("SESSION_COOKIE_DOMAIN_SCOPE", "SESSION_COOKIE_DOMAIN", "'.example.invalid'", "None"),
    ("LITERAL_FALLBACK_KEY", "SECRET_KEY_FALLBACKS", "['synthetic-fallback']", "[secret_store()]"),
    ("CSRF_LITERAL_KEY", "WTF_CSRF_SECRET_KEY", "'synthetic-csrf'", "secret_store()"),
    ("CSRF_DEFAULT_CHECK_OFF", "WTF_CSRF_CHECK_DEFAULT", "False", "True"),
    ("CSRF_HTTPS_REFERRER_CHECK_OFF", "WTF_CSRF_SSL_STRICT", "False", "True"),
    ("CSRF_METHODS_EMPTY", "WTF_CSRF_METHODS", "[]", "['POST', 'PUT', 'PATCH', 'DELETE']"),
    ("MULTIPART_PART_COUNT_UNLIMITED", "MAX_FORM_PARTS", "None", "1000"),
    ("MULTIPART_FIELD_SIZE_UNLIMITED", "MAX_FORM_MEMORY_SIZE", "None", "524288"),
    ("REMEMBER_COOKIE_INSECURE", "REMEMBER_COOKIE_SECURE", "False", "True"),
    ("REMEMBER_COOKIE_JS_READABLE", "REMEMBER_COOKIE_HTTPONLY", "False", "True"),
)

_ASGI_CASES = (
    ("SESSION_COOKIE_INSECURE", "sessions", "SessionMiddleware", "secret_key=key, https_only=False",
     "secret_key=key, https_only=True"),
    ("SESSION_COOKIE_CROSS_SITE", "sessions", "SessionMiddleware", "secret_key=key, same_site='none'",
     "secret_key=key, same_site='lax'"),
    ("SESSION_COOKIE_DOMAIN_SCOPE", "sessions", "SessionMiddleware", "secret_key=key, domain='example.invalid'",
     "secret_key=key, domain=None"),
    ("CORS_ALL_ORIGINS", "cors", "CORSMiddleware", "allow_origins=['*']",
     "allow_origins=['https://app.example.invalid']"),
    ("CORS_NULL_WITH_CREDENTIALS", "cors", "CORSMiddleware", "allow_origins=['null'], allow_credentials=True",
     "allow_origins=['https://app.example.invalid'], allow_credentials=True"),
)

_JWT_CASES = (
    ("AUD", ", audience=audience"),
    ("ISS", ", issuer=issuer"),
    ("SUB", ", subject=subject"),
    ("NBF", ""),
)

_DJANGO_CASES = (
    ("CSRF_MIDDLEWARE_ABSENT",
     "MIDDLEWARE = ['django.contrib.auth.middleware.AuthenticationMiddleware']",
     "MIDDLEWARE = ['django.middleware.csrf.CsrfViewMiddleware', 'django.contrib.auth.middleware.AuthenticationMiddleware']"),
    ("FORWARDED_HOST_TRUST_ENABLED", "USE_X_FORWARDED_HOST = True", "USE_X_FORWARDED_HOST = False"),
    ("SMTP_AUTH_CLEARTEXT",
     "EMAIL_HOST = 'smtp.example.invalid'\nEMAIL_HOST_USER = 'account'\nEMAIL_HOST_PASSWORD = secret_store()\n"
     "EMAIL_USE_TLS = False\nEMAIL_USE_SSL = False",
     "EMAIL_HOST = 'smtp.example.invalid'\nEMAIL_HOST_USER = 'account'\nEMAIL_HOST_PASSWORD = secret_store()\n"
     "EMAIL_USE_TLS = True\nEMAIL_USE_SSL = False"),
    ("LITERAL_DATABASE_PASSWORD",
     "DATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql', 'PASSWORD': 'synthetic-password'}}",
     "DATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql', 'PASSWORD': secret_store()}}"),
    ("REDIS_AUTH_CLEARTEXT",
     "CACHES = {'default': {'BACKEND': 'django.core.cache.backends.redis.RedisCache', "
     "'LOCATION': 'redis://:synthetic-password@cache.example.invalid:6379'}}",
     "CACHES = {'default': {'BACKEND': 'django.core.cache.backends.redis.RedisCache', 'LOCATION': secret_store()}}"),
)

_JS_CASES = (
    ("VITE.PROXY_WS_ORIGIN_REWRITTEN", "vite.config.ts",
     "export default { server: { proxy: { '/events': { target: 'wss://app.example.invalid', "
     "ws: true, rewriteWsOrigin: true } } } }",
     "export default { server: { proxy: { '/events': { target: 'wss://app.example.invalid', "
     "ws: true, rewriteWsOrigin: false } } } }"),
    ("VITE.FS_ROOT_ALLOWED", "vite.config.ts", "export default { server: { fs: { allow: ['/'] } } }",
     "export default { server: { fs: { allow: ['/project/src'] } } }"),
    ("WEB.PUBLIC_SOURCE_MAPS", "vite.config.ts", "export default { build: { sourcemap: 'inline' } }",
     "export default { build: { sourcemap: false } }"),
    ("NEXT.SERVER_ACTION_SUBDOMAIN_ORIGINS", "next.config.mjs",
     "export default { experimental: { serverActions: { allowedOrigins: ['*.example.invalid'] } } }",
     "export default { experimental: { serverActions: { allowedOrigins: ['app.example.invalid'] } } }"),
    ("NEXT.IMAGE_SVG_INLINE", "next.config.mjs",
     "export default { images: { dangerouslyAllowSVG: true, contentDispositionType: 'inline' } }",
     "export default { images: { dangerouslyAllowSVG: true, contentDispositionType: 'attachment' } }"),
    ("NEXT.IMAGE_ALL_REMOTE_HOSTS", "next.config.mjs",
     "export default { images: { remotePatterns: [{ protocol: 'https', hostname: '**' }] } }",
     "export default { images: { remotePatterns: [{ protocol: 'https', hostname: 'images.example.invalid' }] } }"),
    ("NEXT.IMAGE_REMOTE_CLEARTEXT", "next.config.mjs",
     "export default { images: { remotePatterns: [{ protocol: 'http', hostname: 'images.example.invalid' }] } }",
     "export default { images: { remotePatterns: [{ protocol: 'https', hostname: 'images.example.invalid' }] } }"),
    ("JS.SESSION_COOKIE_CROSS_SITE", "app.js",
     "import session from 'express-session'; app.use(session({cookie: {sameSite: 'none', secure: true}}));",
     "import session from 'express-session'; app.use(session({cookie: {sameSite: 'lax', secure: true}}));"),
    ("JS.SESSION_COOKIE_DOMAIN_SCOPE", "app.js",
     "import session from 'express-session'; app.use(session({cookie: {domain: 'example.invalid'}}));",
     "import session from 'express-session'; app.use(session({cookie: {path: '/'}}));"),
)

SOURCE_RULE_IDS = (
    *(f"SRC.PY.{row[0]}" for row in _PYTHON_CASES),
    *(f"SRC.FLASK.{row[0]}" for row in _FLASK_CASES),
    *(f"SRC.ASGI.{row[0]}" for row in _ASGI_CASES),
    *(f"SRC.PYJWT.{claim}_VALIDATION_DISABLED" for claim, _ in _JWT_CASES),
    *(f"SRC.DJANGO.{row[0]}" for row in _DJANGO_CASES),
    *(f"SRC.{row[0]}" for row in _JS_CASES),
)


class ExpandedSourceRulesTests(unittest.TestCase):
    def test_python_literal_api_pairs(self):
        for suffix, imports, unsafe, fixed in _PYTHON_CASES:
            check_pair(self, f"SRC.PY.{suffix}", "application.py", imports + unsafe, imports + fixed)

    def test_flask_literal_setting_pairs(self):
        prefix = "from flask import Flask as App\napp = App(__name__)\n"
        for suffix, name, unsafe, fixed in _FLASK_CASES:
            check_pair(self, f"SRC.FLASK.{suffix}", "application.py",
                       prefix + f"app.config.update({name}={unsafe})",
                       prefix + f"app.config[{name!r}] = {fixed}", line=3)

    def test_asgi_literal_middleware_pairs(self):
        for suffix, module, middleware, unsafe, fixed in _ASGI_CASES:
            prefix = f"from starlette.middleware.{module} import {middleware} as Middleware\n"
            check_pair(self, f"SRC.ASGI.{suffix}", "application.py", prefix + f"Middleware(app, {unsafe})",
                       prefix + f"Middleware(app, {fixed})", line=2)

    def test_pyjwt_claim_validation_pairs(self):
        for claim, expected in _JWT_CASES:
            prefix = "from jwt import decode as verify\n"
            decode = f"verify(token, key, algorithms=['HS256']{expected}, options={{'verify_{claim.lower()}': "
            check_pair(self, f"SRC.PYJWT.{claim}_VALIDATION_DISABLED", "tokens.py",
                       prefix + decode + "False})", prefix + decode + "True})", line=2)

    def test_django_setting_pairs(self):
        prefix = "INSTALLED_APPS = ['django.contrib.auth']\n"
        for suffix, unsafe, fixed in _DJANGO_CASES:
            check_pair(self, f"SRC.DJANGO.{suffix}", "settings.py", prefix + unsafe, prefix + fixed)

    def test_javascript_setting_pairs(self):
        for suffix, name, unsafe, fixed in _JS_CASES:
            check_pair(self, f"SRC.{suffix}", name, unsafe, fixed, line=1)

    def test_explicit_settings_avoid_unrelated_names_and_overrides(self):
        for name, body in (
            ("application.py", "def use(os):\n    os.chmod(path, 0o777)\n"),
            ("application.py", "import os\ndef use(os):\n    os.chmod(path, 0o777)\n"),
            ("application.py", "class Service:\n    import os\n"
             "    def use(self):\n        os.chmod(path, 0o777)\n"),
            ("application.py", "class Service:\n    import os\n"
             "    operations = [os.chmod(path, 0o777) for path in paths]\n"),
            ("application.py", "import requests\nrequests.get('http://127.0.0.1', auth=(user, password))"),
            ("application.py", "import requests\nrequests.get('http://app.localhost.', auth=(user, password))"),
            ("application.py", "from http.server import HTTPServer, SimpleHTTPRequestHandler\n"
             "HTTPServer(('::', port), SimpleHTTPRequestHandler)"),
            ("application.py", "import requests\nrequests.get('http://app.example.invalid', "
             "headers={'Authorization': credentials, **headers})"),
            ("application.py", "import jwt\njwt.decode(token, key, options={'verify_aud': False})"),
            ("application.py", "from jinja2 import Environment\nEnvironment(autoescape=enabled)"),
            ("application.py", "import logging.config\nlogging.config.listen(**policy)"),
            ("application.py", "from flask import Flask\na = Flask(__name__)\n"
             "a.config['SESSION_COOKIE_SECURE'] = False\na.config['SESSION_COOKIE_SECURE'] = True\n"),
            ("application.py", "from flask import Flask\na = Flask(__name__)\n"
             "a.config.from_mapping({'WTF_CSRF_METHODS': [], **defaults})"),
            ("application.py", "import tarfile\n"
             "with tarfile.open(source) as bundle:\n    bundle = wrapper(bundle)\n"
             "    bundle.extractall(target, filter='fully_trusted')"),
            ("application.py", "from werkzeug.middleware.shared_data import SharedDataMiddleware\n"
             "SharedDataMiddleware(app, {'/files': '/', **overrides})"),
            ("settings.py", "INSTALLED_APPS = ['django.contrib.auth']\n"
             "DATABASES = {'default': {'ENGINE': 'django.db.backends.mysql', 'PASSWORD': 'synthetic', **binding}}"),
            ("settings.py", "INSTALLED_APPS = ['django.contrib.auth']\n"
             "DATABASES = {'default': {'ENGINE': 'django.db.backends.mysql', 'PASSWORD': 'synthetic'}, **databases}"),
            ("settings.py", "INSTALLED_APPS = ['django.contrib.auth']\n"
             "MIDDLEWARE = [*base, 'django.contrib.auth.middleware.AuthenticationMiddleware']"),
            ("settings.py", "INSTALLED_APPS = ['django.contrib.auth']\n"
             "FILE_UPLOAD_DIRECTORY_PERMISSIONS = -1"),
            ("vite.config.ts", "export default { server: { fs: { allow: ['/'], ...settings } } }"),
            ("next.config.mjs", "export default { images: { unoptimized: true, "
             "remotePatterns: [{ hostname: '**', protocol: 'http' }] } }"),
            ("app.js", "function session(options) {} app.use(session({cookie: {sameSite: 'none'}}));"),
            ("app.js", "import session from 'express-session'; "
             "app.use(session({cookie: {sameSite: 'none', ...cookieOptions}}));"),
        ):
            with self.subTest(name=name, body=body):
                code, report = scan_text(name, body)
                self.assertEqual((code, report["incomplete"], report["findings"]), (0, False, []))

    def test_scopes_and_sensitive_values(self):
        code, report = scan_text("application.py", "import os\nclass Service:\n    os = local_api\n"
                                 "    def use(self):\n        os.chmod(path, 0o777)\n")
        self.assertEqual((code, report["incomplete"]), (0, False))
        self.assertEqual([(item["rule"], item["line"]) for item in report["findings"]],
                         [("SRC.PY.FILE_WORLD_WRITABLE", 5)])
        code, report = scan_text("settings.py", "INSTALLED_APPS = ['django.contrib.auth']\n"
                                 "DATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql', "
                                 "'PASSWORD': 'secret-test-marker-do-not-render'}}")
        self.assertEqual((code, report["incomplete"]), (1, False))
        self.assertEqual([item["rule"] for item in report["findings"]], ["SRC.DJANGO.LITERAL_DATABASE_PASSWORD"])
        self.assertNotIn("secret-test-marker-do-not-render", str(report))

    def test_existing_rules_cover_additional_literal_forms(self):
        for rule, name, unsafe, fixed in (
            ("SRC.WEB.PUBLIC_SOURCE_MAPS", "next.config.mjs",
             "export default { productionBrowserSourceMaps: true }",
             "export default { productionBrowserSourceMaps: false }"),
            ("SRC.VITE.CORS_ALL_ORIGINS", "vite.config.ts",
             "export default { server: { cors: { origin: '*' } } }",
             "export default { server: { cors: { origin: 'https://app.example.invalid' } } }"),
            ("SRC.TLS.VERIFICATION_DISABLED", "vite.config.ts",
             "export default { server: { proxy: { '/api': { target: 'https://api.example.invalid', secure: false } } } }",
             "export default { server: { proxy: { '/api': { target: 'https://api.example.invalid', secure: true } } } }"),
            ("SRC.TLS.VERIFICATION_DISABLED", "application.py",
             "import requests\nsession = requests.Session()\nsession.verify: bool = False",
             "import requests\nsession = requests.Session()\nsession.verify: bool = True"),
            ("SRC.PY.TAR_EXTRACTION_UNFILTERED", "application.py",
             "import tarfile\nbundle = tarfile.open(source)\nbundle.extraction_filter = tarfile.fully_trusted_filter",
             "import tarfile\nbundle = tarfile.open(source)\nbundle.extraction_filter = tarfile.data_filter"),
            ("SRC.PY.TLS_SESSION_KEYS_LOGGED", "application.py",
             "import ssl\ncontext = ssl.create_default_context()\ncontext.keylog_filename = 'tls-debug.log'",
             "import ssl\ncontext = ssl.create_default_context()\ncontext.keylog_filename = None"),
            ("SRC.VITE.FS_ROOT_ALLOWED", "vite.config.ts",
             r"export default { server: { fs: { allow: ['C:\\'] } } }",
             "export default { server: { fs: { allow: ['C:/projects/app'] } } }"),
        ):
            check_pair(self, rule, name, unsafe, fixed)
