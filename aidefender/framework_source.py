"""Literal Python web framework settings, inspected without importing project code."""

import ast
from stat import S_IWOTH

from .model import Finding


_ASGI_MIDDLEWARE = {
    "starlette.middleware.cors.CORSMiddleware": "cors",
    "fastapi.middleware.cors.CORSMiddleware": "cors",
    "starlette.middleware.sessions.SessionMiddleware": "session",
    "starlette.middleware.trustedhost.TrustedHostMiddleware": "host",
    "fastapi.middleware.trustedhost.TrustedHostMiddleware": "host",
}

_COOKIE_JS_READABLE = (
    "SRC.PY.SESSION_COOKIE_JS_READABLE", "medium",
    "The session cookie is explicitly accessible to browser JavaScript.",
    "Set SESSION_COOKIE_HTTPONLY to True to keep the session cookie out of JavaScript.",
)
_SESSION_SECRET = (
    "SRC.PY.SESSION_LITERAL_SECRET", "high",
    "The session signing key is stored as a literal in the source code.",
    "Load the signing key from a protected environment variable or secret store. Rotate a key that has been shared.",
)
_CORS_CREDENTIALS = (
    "SRC.PY.CORS_CREDENTIALS_ALL", "high",
    "The CORS policy enables credentials and allows every origin.",
    "List only trusted origins when accepting cross-origin credentials.",
)
_FLASK_SETTINGS = {
    "SESSION_COOKIE_HTTPONLY": (False, _COOKIE_JS_READABLE),
    "SECRET_KEY": (None, _SESSION_SECRET),
    "WTF_CSRF_ENABLED": (
        False, (
            "SRC.FLASK.CSRF_DISABLED", "high",
            "The Flask configuration explicitly disables Flask-WTF CSRF protection.",
            "Set WTF_CSRF_ENABLED to True and use CSRFProtect for cookie-authenticated state-changing requests.",
        ),
    ),
}


def _literal(node, value):
    return isinstance(node, ast.Constant) and type(node.value) is type(value) and node.value == value


def _items(node):
    return node.elts if isinstance(node, (ast.List, ast.Tuple)) else ()


def _field(node, key):
    """Resolve the last known occurrence. A trailing overlay can replace any field."""
    if isinstance(node, ast.Dict):
        for name, value in zip(reversed(node.keys), reversed(node.values)):
            if not isinstance(name, ast.Constant):
                return None
            if name.value == key:
                return value
    return None


def _literal_secret(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and bool(node.value)


def _argument(call, name, index=None):
    value = next((arg.value for arg in call.keywords if arg.arg == name), None)
    if value is not None or index is None or index >= len(call.args):
        return value
    if any(isinstance(arg, ast.Starred) for arg in call.args[:index + 1]):
        return None
    return call.args[index]


def _contains(node, value):
    items = node.elts if isinstance(node, ast.Set) else _items(node)
    return any(_literal(item, value) for item in items)


def _flask_setting(add, value, name):
    if name in _FLASK_SETTINGS:
        expected, report = _FLASK_SETTINGS[name]
        unsafe = _literal_secret(value) if expected is None else _literal(value, expected)
        if unsafe:
            add(value, *report)


def check_flask_assignment(add, origin, target, value):
    if origin(target) == "@flask.secret_key":
        _flask_setting(add, value, "SECRET_KEY")
    elif isinstance(target, ast.Subscript) and origin(target.value) == "@flask.config":
        if isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
            _flask_setting(add, value, target.slice.value)


def flask_boolean_override(statement, following):
    """Recognize an adjacent, definite replacement of a Flask boolean option."""
    if not (isinstance(statement, ast.Assign) and isinstance(following, ast.Assign)
            and len(statement.targets) == len(following.targets) == 1
            and _literal(statement.value, False) and _literal(following.value, True)):
        return False
    before, after = statement.targets[0], following.targets[0]
    if not (isinstance(before, ast.Subscript) and isinstance(after, ast.Subscript)):
        return False
    config, later_config = before.value, after.value
    return (
        isinstance(config, ast.Attribute) and isinstance(later_config, ast.Attribute)
        and config.attr == later_config.attr == "config"
        and isinstance(config.value, ast.Name) and isinstance(later_config.value, ast.Name)
        and config.value.id == later_config.value.id
        and any(_literal(before.slice, name) and _literal(after.slice, name)
                for name in ("SESSION_COOKIE_HTTPONLY", "WTF_CSRF_ENABLED"))
    )


def check_framework_call(add, origin, call, function):
    if function in {"@flask.config.update", "@flask.config.from_mapping"}:
        mapping = call.args[0] if len(call.args) == 1 else None
        has_overlay = any(arg.arg is None for arg in call.keywords)
        for name in _FLASK_SETTINGS:
            value = _argument(call, name)
            if value is None and not has_overlay:
                value = _field(mapping, name)
            _flask_setting(add, value, name)
    elif function in {"uvicorn.run", "uvicorn.Config", "uvicorn.config.Config", "uvicorn.main.run"}:
        trusted = _argument(call, "forwarded_allow_ips")
        proxy_headers = _argument(call, "proxy_headers")
        omitted = (proxy_headers is None and len(call.args) <= 1
                   and not any(isinstance(arg, ast.Starred) for arg in call.args)
                   and all(arg.arg is not None for arg in call.keywords))
        wildcard = _literal(trusted, "*") or (
            isinstance(trusted, ast.List) and len(trusted.elts) == 1 and _literal(trusted.elts[0], "*")
        )
        if wildcard and (omitted or _literal(proxy_headers, True)):
            add(trusted, "SRC.UVICORN.ALL_PROXIES_TRUSTED", "high",
                "Uvicorn trusts forwarded client and scheme headers from every connecting peer.",
                "List trusted proxy IPs or networks in forwarded_allow_ips, or disable proxy headers.")
    elif function in {"jwt.decode", "jwt.decode_complete", "jwt.api_jwt.decode", "jwt.api_jwt.decode_complete"}:
        options = _argument(call, "options", 3)
        for field, rule, severity, message, remediation in (
            ("verify_signature", "SRC.PYJWT.SIGNATURE_DISABLED", "high",
             "This PyJWT call explicitly skips token signature validation.",
             "Keep signature validation enabled and use a trusted key and a fixed list of allowed algorithms."),
            ("verify_exp", "SRC.PYJWT.EXPIRATION_DISABLED", "medium",
             "This PyJWT call explicitly skips token expiration validation.",
             "Keep expiration validation enabled and require the exp claim for tokens that must expire."),
        ):
            setting = _field(options, field)
            if _literal(setting, False):
                add(setting, rule, severity, message, remediation)
    elif function in {"jwt.encode", "jwt.api_jwt.encode"}:
        key = _argument(call, "key", 1)
        if _literal_secret(key):
            add(key, "SRC.PYJWT.LITERAL_SIGNING_KEY", "high",
                "This PyJWT signing call uses a literal key from the source code.",
                "Load the signing key from a protected environment variable or secret store. Rotate a key that has been shared.")
    elif function in _ASGI_MIDDLEWARE:
        _check_asgi_middleware(add, call, _ASGI_MIDDLEWARE[function])
    elif function in {"starlette.middleware.Middleware", "@asgi.add_middleware"}:
        parameter = "cls" if function == "starlette.middleware.Middleware" else "middleware_class"
        middleware = _ASGI_MIDDLEWARE.get(origin(_argument(call, parameter, 0)))
        if middleware:
            # The first argument replaces the middleware's application argument.
            _check_asgi_middleware(add, call, middleware)


def _check_asgi_middleware(add, call, middleware):
    if middleware == "cors":
        credentials = _argument(call, "allow_credentials", 4)
        origins = _argument(call, "allow_origins", 1)
        regex = _argument(call, "allow_origin_regex", 5)
        if _literal(credentials, True) and (
            _contains(origins, "*") or any(_literal(regex, pattern) for pattern in (".*", "^.*$", ".+", "^.+$"))
        ):
            add(credentials, *_CORS_CREDENTIALS)
    elif middleware == "host":
        hosts = _argument(call, "allowed_hosts", 1)
        if _contains(hosts, "*"):
            add(hosts, "SRC.ASGI.HOST_CHECK_WILDCARD", "medium",
                "The ASGI trusted-host middleware explicitly accepts every hostname.",
                "List the hostnames that this application should serve in allowed_hosts.")
    elif middleware == "session":
        key = _argument(call, "secret_key", 1)
        if _literal_secret(key):
            add(key, *_SESSION_SECRET)


def django_framework_findings(path, settings):
    findings = []

    def add(node, rule, severity, message, remediation):
        findings.append(Finding(rule, severity, path, node.lineno, message, remediation))

    hashers = _items(settings.get("PASSWORD_HASHERS"))
    if hashers and any(_literal(hashers[0], f"django.contrib.auth.hashers.{name}")
                       for name in ("MD5PasswordHasher", "UnsaltedMD5PasswordHasher")):
        add(hashers[0], "SRC.DJANGO.MD5_PRIMARY_HASHER", "high",
            "Django selects a fast MD5-based hasher for new passwords.",
            "Put a modern password hasher such as PBKDF2 or Argon2 first and migrate legacy hashes.")
    permissions = settings.get("FILE_UPLOAD_PERMISSIONS")
    if (isinstance(permissions, ast.Constant) and type(permissions.value) is int
            and 0 <= permissions.value <= 0o7777 and permissions.value & S_IWOTH):
        add(permissions, "SRC.DJANGO.UPLOAD_WORLD_WRITABLE", "medium",
            "Django grants write permission on uploaded files to all local users.",
            "Set FILE_UPLOAD_PERMISSIONS to a restricted mode such as 0o640.")
    for engine in _items(settings.get("TEMPLATES")):
        backend = _field(engine, "BACKEND")
        autoescape = _field(_field(engine, "OPTIONS"), "autoescape")
        if (_literal(autoescape, False) and
                any(_literal(backend, name) for name in (
                    "django.template.backends.django.DjangoTemplates", "django.template.backends.jinja2.Jinja2",
                ))):
            add(autoescape, "SRC.DJANGO.TEMPLATE_AUTOESCAPE_OFF", "medium",
                "A Django template engine explicitly disables automatic HTML escaping.",
                "Keep autoescape enabled for HTML and isolate non-HTML templates in a dedicated engine.")
    validators = settings.get("AUTH_PASSWORD_VALIDATORS")
    if isinstance(validators, (ast.List, ast.Tuple)) and not validators.elts:
        add(validators, "SRC.DJANGO.PASSWORD_VALIDATORS_EMPTY", "medium",
            "Django explicitly disables its configured password validators.",
            "Configure Django password validators for minimum length and common passwords.")
    cookie = settings.get("SESSION_COOKIE_HTTPONLY")
    if _literal(cookie, False):
        add(cookie, *_COOKIE_JS_READABLE)
    credentials = settings.get("CORS_ALLOW_CREDENTIALS")
    if (_literal(credentials, True) and _literal(settings.get("CORS_ALLOW_ALL_ORIGINS"), True)
            and _contains(settings.get("MIDDLEWARE"), "corsheaders.middleware.CorsMiddleware")):
        add(credentials, *_CORS_CREDENTIALS)
    return findings
