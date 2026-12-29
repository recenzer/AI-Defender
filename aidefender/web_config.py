"""Audit explicit Django web settings without importing applications or evaluating code."""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import urlsplit

from .framework_source import _field, _items, _literal, _literal_fields, _literal_secret
from .model import Finding


@dataclass(frozen=True)
class _Rule:
    suffix: str
    setting: str
    matches: Callable[[ast.expr], bool]
    message: str
    fix: str
    description_ru: str
    fix_ru: str
    severity: str = "medium"

    @property
    def code(self) -> str:
        return "SRC.DJANGO." + self.suffix


def _is(*values):
    return lambda node: any(_literal(node, value) for value in values)


def _contains_all_pattern(node):
    # Recognize a few unconditional patterns without running user-supplied regexes.
    return any(_is("", "^", ".*", "^.*", ".*$", "^.*$", ".+", "^.+$")(item) for item in _items(node))


def _allows_any(node):
    items = _items(node)
    return (isinstance(node, (ast.List, ast.Tuple))
            and all(_literal(item, "rest_framework.permissions.AllowAny") for item in items))


def _wildcard_origin(node):
    return any(isinstance(item, ast.Constant) and isinstance(item.value, str)
               and item.value.startswith(("https://*.", "http://*.")) for item in _items(node))


_RULES = (
    _Rule("HTTPS_REDIRECT_OFF", "SECURE_SSL_REDIRECT", _is(False),
          "Django HTTPS redirection is explicitly disabled.",
          "Enforce HTTPS at the reverse proxy or enable SECURE_SSL_REDIRECT.",
          "Перенаправление на HTTPS в Django отключено.",
          "Включи перенаправление на HTTPS на прокси или в SECURE_SSL_REDIRECT.", "low"),
    _Rule("HSTS_OFF", "SECURE_HSTS_SECONDS", _is(0),
          "Django is configured with a zero HSTS lifetime.",
          "Check HSTS at the edge and set a positive lifetime after verifying HTTPS.",
          "Срок HSTS в Django равен нулю.",
          "Проверь HSTS на прокси. После проверки HTTPS задай положительный срок HSTS.", "low"),
    _Rule("NOSNIFF_OFF", "SECURE_CONTENT_TYPE_NOSNIFF", _is(False),
          "Django's nosniff protection is disabled.",
          "Enable SECURE_CONTENT_TYPE_NOSNIFF and serve files with correct MIME types.",
          "В Django отключён запрет на угадывание типа содержимого.",
          "Включи SECURE_CONTENT_TYPE_NOSNIFF и проверь типы отдаваемых файлов."),
    _Rule("REFERRER_FULL_URL", "SECURE_REFERRER_POLICY", _is("unsafe-url"),
          "The referrer policy permits sharing the URL path and query across origins.",
          "Use same-origin or strict-origin-when-cross-origin.",
          "Политика Referer разрешает передавать путь и параметры URL сторонним сайтам.",
          "Задай same-origin или strict-origin-when-cross-origin."),
    _Rule("OPENER_ISOLATION_OFF", "SECURE_CROSS_ORIGIN_OPENER_POLICY", _is("unsafe-none", None),
          "Django opener isolation is disabled.",
          "Review popup integrations and use same-origin where possible.",
          "Django не включает изоляцию окон от сторонних сайтов.",
          "Проверь вход через всплывающие окна и по возможности задай same-origin.", "low"),
    _Rule("SESSION_CROSS_SITE", "SESSION_COOKIE_SAMESITE", _is("None", "none", "NONE"),
          "The session cookie requests cross-site delivery.",
          "Prefer Lax or Strict unless cross-site sessions are required.",
          "Для cookie сессии разрешена отправка между сайтами.",
          "Если межсайтовые сессии не нужны, задай Lax или Strict."),
    _Rule("CSRF_CROSS_SITE", "CSRF_COOKIE_SAMESITE", _is("None", "none", "NONE"),
          "The CSRF cookie requests cross-site delivery.",
          "Use Lax or Strict unless cross-site requests are required.",
          "Для CSRF-cookie разрешена отправка между сайтами.",
          "Проверь необходимость межсайтовых запросов и по возможности задай Lax или Strict.", "low"),
    _Rule("CSRF_WILDCARD_ORIGINS", "CSRF_TRUSTED_ORIGINS", _wildcard_origin,
          "Django trusts a wildcard set of subdomains for CSRF origin checks.",
          "List only the origins that need to submit requests.",
          "Проверка источника CSRF доверяет всем поддоменам указанного домена.",
          "Перечисли только те источники, которым нужно отправлять запросы."),
    _Rule("HTTPS_EXEMPT_ALL", "SECURE_REDIRECT_EXEMPT", _contains_all_pattern,
          "A Django HTTPS redirect exemption matches every nonempty path.",
          "Restrict the exception to the specific routes that require HTTP.",
          "Исключение из перенаправления на HTTPS охватывает все непустые пути.",
          "Оставь только конкретные пути, которым нужен HTTP."),
    _Rule("REQUEST_SIZE_UNLIMITED", "DATA_UPLOAD_MAX_MEMORY_SIZE", _is(None),
          "Django's request data size check is disabled.",
          "Set a finite request data limit and limit uploads at the proxy.",
          "Django не ограничивает размер данных запроса без учёта загружаемых файлов.",
          "Задай лимит данных запроса и отдельно ограничь загрузки на прокси."),
    _Rule("REQUEST_FIELDS_UNLIMITED", "DATA_UPLOAD_MAX_NUMBER_FIELDS", _is(None),
          "The Django request field count limit is disabled.",
          "Set a finite field count appropriate for the largest form.",
          "В Django снят лимит на количество полей запроса.",
          "Ограничь число полей с учётом самой большой формы."),
    _Rule("UPLOAD_COUNT_UNLIMITED", "DATA_UPLOAD_MAX_NUMBER_FILES", _is(None),
          "Django's per-request uploaded file count limit is disabled.",
          "Set a finite maximum number of files per request.",
          "В Django снят лимит числа файлов в одном запросе.",
          "Задай максимальное число файлов в одном запросе."),
    _Rule("UPLOAD_DIRECTORY_WORLD_WRITABLE", "FILE_UPLOAD_DIRECTORY_PERMISSIONS",
          lambda n: isinstance(n, ast.Constant) and type(n.value) is int and 0 <= n.value <= 0o7777
          and bool(n.value & 0o002),
          "Django requests world-writable upload directories.",
          "Remove write permission for others and restrict the upload directory.",
          "Для каталогов загрузки Django запрошены права записи для всех.",
          "Убери право записи для остальных пользователей, например задай 0o750."),
    _Rule("EXCEPTIONS_PROPAGATE", "DEBUG_PROPAGATE_EXCEPTIONS", _is(True),
          "Django propagates exceptions to the outer server instead of handling them.",
          "Disable DEBUG_PROPAGATE_EXCEPTIONS in deployment and check server error pages.",
          "Django передаёт необработанные исключения внешнему серверу.",
          "Отключи DEBUG_PROPAGATE_EXCEPTIONS и проверь страницы ошибок сервера."),
    _Rule("CLIENT_SIDE_SESSION", "SESSION_ENGINE", _is("django.contrib.sessions.backends.signed_cookies"),
          "Django stores session data in signed, client-readable cookies.",
          "Keep sensitive state in a server-side session backend and review logout revocation.",
          "Django хранит данные сессии в подписанной cookie, содержимое которой доступно клиенту.",
          "Храни приватные данные на сервере и проверь отзыв сессии при выходе.", "low"),
    _Rule("SESSION_DOMAIN_SCOPE", "SESSION_COOKIE_DOMAIN",
          lambda n: isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.startswith("."),
          "The Django session cookie domain explicitly includes subdomains.",
          "Use a host-only cookie unless every subdomain is trusted.",
          "Домен сессионной cookie явно включает поддомены.",
          "Если среди поддоменов есть недоверенные, задай SESSION_COOKIE_DOMAIN=None.", "low"),
    _Rule("LITERAL_FALLBACK_KEY", "SECRET_KEY_FALLBACKS", lambda n: any(map(_literal_secret, _items(n))),
          "Django fallback signing keys include a literal value.",
          "Load fallback keys from protected storage and retire old keys promptly.",
          "Резервный ключ подписи Django записан в коде.",
          "Загружай ключи из защищённого хранилища и удаляй старые ключи после ротации.", "high"),
    _Rule("EMAIL_TO_CONSOLE", "EMAIL_BACKEND", _is("django.core.mail.backends.console.EmailBackend"),
          "Django prints outgoing emails, potentially including password reset links.",
          "Use a delivery backend that does not log message bodies in deployment.",
          "Django печатает письма в консоль, включая возможные ссылки сброса паролей.",
          "Для рабочего окружения выбери отправку почты без записи текста писем в журнал."),
    _Rule("CORS_ALLOW_ALL", "CORS_ALLOW_ALL_ORIGINS", _is(True),
          "django-cors-headers is configured to allow all origins.",
          "Disable CORS_ALLOW_ALL_ORIGINS and list the trusted origins.",
          "В django-cors-headers разрешены все источники CORS.",
          "Отключи CORS_ALLOW_ALL_ORIGINS и перечисли доверенные источники."),
    _Rule("CORS_REGEX_ALL", "CORS_ALLOWED_ORIGIN_REGEXES", _contains_all_pattern,
          "A CORS origin pattern accepts every origin.",
          "Remove the catch-all pattern and restrict the allowed origins.",
          "Шаблон CORS подходит к любому источнику.",
          "Удали универсальный шаблон и перечисли разрешённые источники."),
    _Rule("DRF_PUBLIC_DEFAULT", "REST_FRAMEWORK.DEFAULT_PERMISSION_CLASSES", _allows_any,
          "The REST framework default permission list imposes no access restriction.",
          "Require authentication by default and mark public views explicitly.",
          "В Django REST framework стандартный список разрешений не ограничивает доступ.",
          "По умолчанию требуй вход и явно укажи публичные представления."),
    _Rule("DRF_NO_AUTHENTICATION", "REST_FRAMEWORK.DEFAULT_AUTHENTICATION_CLASSES",
          lambda n: isinstance(n, (ast.List, ast.Tuple)) and not n.elts,
          "Django REST framework has an empty default authenticator list.",
          "Configure authenticators for protected views or restore the default list.",
          "В Django REST framework пуст список способов аутентификации по умолчанию.",
          "Задай аутентификацию для закрытых представлений или верни стандартный список."),
    _Rule("JWT_LITERAL_SIGNING_KEY", "SIMPLE_JWT.SIGNING_KEY", _literal_secret,
          "Simple JWT uses a literal signing key.",
          "Rotate the signing key and load its replacement from protected storage.",
          "Ключ подписи Simple JWT записан в коде.",
          "Замени ключ подписи и загружай его из защищённого хранилища.", "high"),
    _Rule("JWT_ROTATION_NO_BLACKLIST", "SIMPLE_JWT.BLACKLIST_AFTER_ROTATION", _is(False),
          "Simple JWT refresh rotation explicitly skips blacklisting prior tokens.",
          "Enable the blacklist app and BLACKLIST_AFTER_ROTATION when rotating tokens.",
          "При ротации Simple JWT предыдущий токен обновления не попадает в список отозванных.",
          "Подключи приложение token_blacklist и включи BLACKLIST_AFTER_ROTATION."),
    _Rule("JWT_INACTIVE_USERS", "SIMPLE_JWT.CHECK_USER_IS_ACTIVE", _is(False),
          "Simple JWT's active-user check is explicitly disabled.",
          "Enable CHECK_USER_IS_ACTIVE and test suspended accounts.",
          "В Simple JWT отключена проверка активности пользователя.",
          "Включи CHECK_USER_IS_ACTIVE и проверь вход заблокированной учётной записи.", "high"),
)

WEB_GUIDANCE = {rule.code: (rule.description_ru, rule.fix_ru) for rule in _RULES}


def django_web_findings(path: str, settings: dict[str, ast.expr]) -> list[Finding]:
    """Inspect only settings files recognized by the shared Django source scanner."""
    findings = []
    for rule in _RULES:
        root, _, field = rule.setting.partition(".")
        node = settings.get(root)
        if field:
            node = _field(node, field)
        if node is None or not rule.matches(node):
            continue
        if field == "BLACKLIST_AFTER_ROTATION" and not _literal(
            _field(settings[root], "ROTATE_REFRESH_TOKENS"), True
        ):
            continue
        if root == "CSRF_COOKIE_SAMESITE" and _literal(settings.get("CSRF_USE_SESSIONS"), True):
            continue
        if root == "SECURE_REDIRECT_EXEMPT" and _literal(settings.get("SECURE_SSL_REDIRECT"), False):
            continue
        findings.append(Finding(rule.code, rule.severity, path, node.lineno, rule.message, rule.fix))
    findings.extend(_django_deployment_findings(path, settings))
    return findings


def _literal_string(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _remote_host(host):
    host = host.casefold().rstrip(".") if host else ""
    if not host or host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        return not ip_address(host).is_loopback
    except ValueError:
        return not host.startswith(("/", "\\"))


def _django_deployment_findings(path, settings):
    findings = []

    def add(node, rule, severity, message, fix):
        findings.append(Finding(f"SRC.DJANGO.{rule}", severity, path, node.lineno, message, fix))

    middleware = _items(settings.get("MIDDLEWARE"))
    if (middleware and all(_literal_string(item) for item in middleware)
            and any(_literal(item, "django.contrib.auth.middleware.AuthenticationMiddleware") for item in middleware)
            and not any(_literal(item, "django.middleware.csrf.CsrfViewMiddleware") for item in middleware)):
        add(settings["MIDDLEWARE"], "CSRF_MIDDLEWARE_ABSENT", "medium",
            "The explicit Django middleware list has authentication without the built-in CSRF middleware.",
            "Install CsrfViewMiddleware for session-authenticated requests or verify equivalent protection on each view.")

    forwarded = settings.get("USE_X_FORWARDED_HOST")
    if _literal(forwarded, True):
        add(forwarded, "FORWARDED_HOST_TRUST_ENABLED", "low",
            "Django is configured to read the host from X-Forwarded-Host.",
            "Enable this only behind a trusted proxy that overwrites incoming forwarding headers.")

    host = settings.get("EMAIL_HOST")
    backend = settings.get("EMAIL_BACKEND")
    mail_password = settings.get("EMAIL_HOST_PASSWORD")
    if ((backend is None or _literal(backend, "django.core.mail.backends.smtp.EmailBackend"))
            and _remote_host(_literal_string(host)) and _literal_secret(settings.get("EMAIL_HOST_USER"))
            and mail_password is not None and not _literal(mail_password, "") and not _literal(mail_password, None)
            and all(_literal(settings.get(name), False) for name in ("EMAIL_USE_TLS", "EMAIL_USE_SSL"))):
        add(host, "SMTP_AUTH_CLEARTEXT", "high",
            "Django configures authenticated remote SMTP with both transport encryption options disabled.",
            "Configure verified STARTTLS or implicit TLS as required by the SMTP provider.")

    for database in _literal_fields(settings.get("DATABASES")).values():
        engine = _literal_string(_field(database, "ENGINE"))
        password = _field(database, "PASSWORD")
        if engine in {"django.db.backends.postgresql", "django.db.backends.mysql", "django.db.backends.oracle"} and (
            _literal_secret(password)
        ):
            add(password, "LITERAL_DATABASE_PASSWORD", "high",
                "A Django database configuration embeds its password in source.",
                "Load database passwords from protected configuration and rotate credentials that were shared.")

    for cache in _literal_fields(settings.get("CACHES")).values():
        if not any(_literal(_field(cache, "BACKEND"), name) for name in
                   ("django.core.cache.backends.redis.RedisCache", "django_redis.cache.RedisCache")):
            continue
        location = _field(cache, "LOCATION")
        for endpoint in _items(location) or (location,):
            try:
                address = urlsplit(_literal_string(endpoint))
                cleartext_credentials = (
                    address.scheme == "redis" and bool(address.password) and _remote_host(address.hostname)
                )
            except ValueError:
                continue
            if cleartext_credentials:
                add(endpoint, "REDIS_AUTH_CLEARTEXT", "high",
                    "A remote Django Redis cache connection includes credentials in a cleartext Redis URL.",
                    "Use a verified rediss:// connection and load credentials from protected configuration.")
    return findings
