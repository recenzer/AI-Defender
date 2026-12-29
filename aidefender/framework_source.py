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


def _literal_fields(node):
    """Resolve the final string fields in one pass, stopping at an opaque overlay."""
    fields = {}
    if isinstance(node, ast.Dict):
        for key, value in zip(reversed(node.keys), reversed(node.values)):
            if not isinstance(key, ast.Constant):
                break
            if isinstance(key.value, str):
                fields.setdefault(key.value, value)
    return fields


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


def _cross_site(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.lower() == "none"


def _cookie_domain(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and bool(node.value.strip(". "))


_FLASK_POLICIES = {
    "SESSION_COOKIE_SECURE": (
        lambda value: _literal(value, False), "SESSION_COOKIE_INSECURE", "medium",
        "Flask explicitly allows the session cookie over HTTP.", "Set SESSION_COOKIE_SECURE and enforce HTTPS.",
    ),
    "SESSION_COOKIE_SAMESITE": (
        _cross_site, "SESSION_COOKIE_CROSS_SITE", "medium",
        "Flask requests cross-site delivery for its session cookie.", "Use Lax or Strict when cross-site sessions are unnecessary.",
    ),
    "SESSION_COOKIE_DOMAIN": (
        _cookie_domain, "SESSION_COOKIE_DOMAIN_SCOPE", "low",
        "Flask sets an explicit cookie domain that includes its subdomains.", "Use a host-only session cookie unless the subdomains are trusted.",
    ),
    "SECRET_KEY_FALLBACKS": (
        lambda value: any(map(_literal_secret, _items(value))), "LITERAL_FALLBACK_KEY", "high",
        "Flask embeds a fallback session signing key in source.", "Load fallback keys securely and remove retired keys after rotation.",
    ),
    "WTF_CSRF_SECRET_KEY": (
        _literal_secret, "CSRF_LITERAL_KEY", "high",
        "Flask-WTF uses a literal key to sign CSRF tokens.", "Load the CSRF signing key from protected configuration and rotate it if shared.",
    ),
    "WTF_CSRF_CHECK_DEFAULT": (
        lambda value: _literal(value, False), "CSRF_DEFAULT_CHECK_OFF", "medium",
        "Flask-WTF will skip automatic CSRF checks unless an application hook requests them.",
        "Enable automatic checks by default and exempt only routes with another verified protection.",
    ),
    "WTF_CSRF_SSL_STRICT": (
        lambda value: _literal(value, False), "CSRF_HTTPS_REFERRER_CHECK_OFF", "medium",
        "Flask-WTF is configured to skip its HTTPS referrer check.", "Enable the referrer check and verify HTTPS forwarding.",
    ),
    "WTF_CSRF_METHODS": (
        lambda value: isinstance(value, (ast.List, ast.Tuple)) and not value.elts, "CSRF_METHODS_EMPTY", "high",
        "Flask-WTF has an empty list of HTTP methods to protect with CSRF checks.",
        "Restore protection for state-changing HTTP methods.",
    ),
    "MAX_FORM_PARTS": (
        lambda value: _literal(value, None), "MULTIPART_PART_COUNT_UNLIMITED", "medium",
        "Flask's multipart form part-count limit is disabled.",
        "Keep a finite part-count limit appropriate for the largest accepted form.",
    ),
    "MAX_FORM_MEMORY_SIZE": (
        lambda value: _literal(value, None), "MULTIPART_FIELD_SIZE_UNLIMITED", "medium",
        "Flask's multipart non-file field size limit is disabled.",
        "Set a finite size limit for non-file fields in multipart forms.",
    ),
    "REMEMBER_COOKIE_SECURE": (
        lambda value: _literal(value, False), "REMEMBER_COOKIE_INSECURE", "medium",
        "Flask-Login explicitly allows its persistent authentication cookie over HTTP.",
        "Set REMEMBER_COOKIE_SECURE and enforce HTTPS.",
    ),
    "REMEMBER_COOKIE_HTTPONLY": (
        lambda value: _literal(value, False), "REMEMBER_COOKIE_JS_READABLE", "medium",
        "Flask-Login explicitly permits browser scripts to read the persistent authentication cookie.",
        "Keep REMEMBER_COOKIE_HTTPONLY enabled.",
    ),
}


def _flask_setting(add, value, name):
    if name in _FLASK_SETTINGS:
        expected, report = _FLASK_SETTINGS[name]
        unsafe = _literal_secret(value) if expected is None else _literal(value, expected)
        if unsafe:
            add(value, *report)
    if name in _FLASK_POLICIES:
        unsafe, suffix, severity, message, fix = _FLASK_POLICIES[name]
        if unsafe(value):
            add(value, f"SRC.FLASK.{suffix}", severity, message, fix)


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
        and isinstance(before.slice, ast.Constant) and isinstance(before.slice.value, str)
        and _literal(after.slice, before.slice.value)
    )


def check_framework_call(add, origin, call, function):
    if function in {"@flask.config.update", "@flask.config.from_mapping"}:
        mapping = call.args[0] if len(call.args) == 1 else None
        has_overlay = any(arg.arg is None for arg in call.keywords)
        for name in (*_FLASK_SETTINGS, *_FLASK_POLICIES):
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
        if not _literal(_field(options, "verify_signature"), False):
            for claim, target, label in (
                ("aud", "audience", "audience"),
                ("iss", "issuer", "issuer"),
                ("sub", "subject", "subject"),
                ("nbf", None, "not-before time"),
            ):
                setting = _field(options, f"verify_{claim}")
                expected = _argument(call, target) if target else None
                if _literal(setting, False) and (
                    not target or expected is not None and not _literal(expected, None)
                ):
                    add(setting, f"SRC.PYJWT.{claim.upper()}_VALIDATION_DISABLED", "medium",
                        f"PyJWT explicitly skips validation of the token's {label}.",
                        f"Keep {label} validation enabled and verify the claims required by the application.")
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
        broad = (
            _contains(origins, "*") or any(_literal(regex, pattern) for pattern in (".*", "^.*$", ".+", "^.+$"))
        )
        if broad:
            if _literal(credentials, True):
                add(credentials, *_CORS_CREDENTIALS)
            else:
                add(origins if _contains(origins, "*") else regex, "SRC.ASGI.CORS_ALL_ORIGINS", "medium",
                    "ASGI CORS middleware accepts requests from arbitrary origins.",
                    "List trusted origins explicitly unless the API is intentionally public.")
        elif _literal(credentials, True) and _contains(origins, "null"):
            add(origins, "SRC.ASGI.CORS_NULL_WITH_CREDENTIALS", "high",
                "ASGI CORS middleware permits credentialed requests from opaque origins serialized as null.",
                "Remove the null origin and allow only verified application origins.")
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
        https = _argument(call, "https_only", 6)
        same_site = _argument(call, "same_site", 5)
        domain = _argument(call, "domain", 7)
        if _literal(https, False):
            add(https, "SRC.ASGI.SESSION_COOKIE_INSECURE", "medium",
                "ASGI session middleware explicitly allows its cookie over HTTP.",
                "Set https_only=True and enforce HTTPS.")
        if _cross_site(same_site):
            add(same_site, "SRC.ASGI.SESSION_COOKIE_CROSS_SITE", "medium",
                "ASGI session middleware requests cross-site cookie delivery.",
                "Use same_site='lax' or 'strict' unless cross-site sessions are required.")
        if _cookie_domain(domain):
            add(domain, "SRC.ASGI.SESSION_COOKIE_DOMAIN_SCOPE", "low",
                "ASGI session middleware assigns a cookie domain that includes subdomains.",
                "Omit domain for a host-only cookie unless all subdomains are trusted.")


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
