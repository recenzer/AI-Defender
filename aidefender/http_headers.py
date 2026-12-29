"""Passive checks for explicit HTTP response settings. Never echo captured data."""

import re
from urllib.parse import urlsplit

from .model import Finding

# Fixed messages keep origins, extension parameters and other header data local.
_RULES = {
    "HTTP-REFERRER-INVALID": (
        "Referrer-Policy has no recognized fallback.", "Use strict-origin-when-cross-origin or no-referrer.",
        "В Referrer-Policy нет распознанной политики.", "Укажи strict-origin-when-cross-origin или no-referrer."),
    "HTTP-REFERRER-FULL": (
        "Referrer-Policy can share paths and queries across origins.", "Limit cross-origin referrers to the origin.",
        "Другой сайт может получить путь и параметры ссылки.", "Выбери strict-origin-when-cross-origin или no-referrer."),
    "HTTP-COOP-INVALID": (
        "Cross-Origin-Opener-Policy has an unknown or repeated value.", "Set one supported opener policy.",
        "Неоднозначная или неизвестная политика открывающего окна.", "Укажи одну Cross-Origin-Opener-Policy, например same-origin."),
    "HTTP-COEP-INVALID": (
        "Cross-Origin-Embedder-Policy has an unknown or repeated value.", "Set one supported embedder policy.",
        "Неоднозначная или неизвестная политика встраивания ресурсов.", "Укажи одну Cross-Origin-Embedder-Policy, например require-corp."),
    "HTTP-CORP-INVALID": (
        "Cross-Origin-Resource-Policy has an unknown or repeated value.", "Set same-origin, same-site or cross-origin once.",
        "Неоднозначная или неизвестная политика доступа к ресурсу.", "Задай одно значение Cross-Origin-Resource-Policy, например same-origin."),
    "HTTP-CORS-MULTIPLE-ORIGINS": (
        "Access-Control-Allow-Origin contains multiple entries.", "Return one approved origin per response.",
        "Сервер возвращает несколько источников в Access-Control-Allow-Origin.", "Верни один разрешённый источник."),
    "HTTP-CORS-CREDENTIALS-WILDCARD": (
        "A wildcard origin cannot authorize credentialed CORS.", "Return an approved origin or remove credential support.",
        "Источник * несовместим с CORS с учётными данными.", "Укажи доверенный источник или отключи передачу учётных данных."),
    "HTTP-CORS-CREDENTIALS-INVALID": (
        "Access-Control-Allow-Credentials is repeated or differs from true.", "Send true once or omit the field.",
        "Некорректный Access-Control-Allow-Credentials.", "Передай true в нижнем регистре один раз или убери заголовок."),
    "HTTP-CORS-METHODS-WILDCARD": (
        "A method wildcard does not cover credentialed requests.", "List approved methods explicitly.",
        "Звёздочка не разрешает все методы с учётными данными.", "Перечисли нужные методы в Access-Control-Allow-Methods."),
    "HTTP-CORS-HEADERS-WILDCARD": (
        "A request header wildcard does not cover credentialed requests.", "List approved request headers.",
        "Звёздочка не разрешает все заголовки запроса с учётными данными.", "Перечисли нужные поля в Access-Control-Allow-Headers."),
    "HTTP-CORS-EXPOSE-WILDCARD": (
        "An expose wildcard does not cover credentialed requests.", "List readable response headers explicitly.",
        "Звёздочка не открывает все заголовки ответа с учётными данными.", "Перечисли доступные поля в Access-Control-Expose-Headers."),
    "HTTP-CORS-FORBIDDEN-METHOD": (
        "CORS advertises a method forbidden by Fetch.", "Remove CONNECT, TRACE and TRACK from allowed methods.",
        "CORS перечисляет метод, запрещённый браузером.", "Убери CONNECT, TRACE и TRACK из Access-Control-Allow-Methods."),
    "HTTP-CORS-INSECURE-ORIGIN": (
        "This HTTPS response allows credentialed CORS from an HTTP origin.", "Allow only trusted HTTPS origins.",
        "Ответ HTTPS разрешает CORS с учётными данными для HTTP-источника.", "Оставь только доверенные HTTPS-источники."),
    "HTTP-CORS-ORIGIN-NOT-SERIALIZED": (
        "Access-Control-Allow-Origin has a path, query, fragment, credentials or missing host.",
        "Send a serialized origin such as https://app.example without a trailing slash.",
        "В Access-Control-Allow-Origin указан URL вместо origin.",
        "Укажи только схему, хост и нестандартный порт, без завершающего слеша."),
    "HTTP-CLEAR-SITE-DATA-UNQUOTED": (
        "Clear-Site-Data uses an unquoted data type that browsers may ignore.",
        "Place double quotes around each data type and verify the browser clears it.",
        "Тип данных в Clear-Site-Data указан без двойных кавычек.",
        "Возьми каждый тип в двойные кавычки и проверь очистку в браузере."),
    "HTTP-LENGTH-CONFLICT": (
        "The response supplies conflicting Content-Length values.",
        "Have one framing layer compute and emit a consistent length.",
        "Ответ передаёт разные значения Content-Length.",
        "Проверь, что длину сообщения определяет один компонент цепочки."),
    "HTTP-TRANSFER-WITH-LENGTH": (
        "This response combines chunked transfer coding and Content-Length.",
        "Remove Content-Length when transfer coding defines the message framing.",
        "В ответе одновременно указаны chunked и Content-Length.",
        "При chunked убери Content-Length и проверь конфигурацию прокси."),
    "HTTP-HTTPS-REDIRECT-TO-HTTP": (
        "An HTTPS redirect response points to an explicit HTTP URL.",
        "Use an HTTPS or relative destination when the redirected request must stay secure.",
        "HTTPS-ответ перенаправляет на адрес HTTP.",
        "Используй HTTPS или относительный адрес, если запрос должен остаться защищённым."),
    "HTTP-CACHE-NO-STORE-ARGUMENT": (
        "Cache-Control attaches an argument to no-store.", "Use no-store without a value.",
        "Директива no-store содержит лишний аргумент.", "Задай Cache-Control с no-store без значения."),
    "HTTP-CACHE-AGE-INVALID": (
        "Cache-Control has a nonnumeric freshness lifetime.", "Use nonnegative integer seconds for max-age and s-maxage.",
        "Некорректный срок хранения ответа в кэше.", "Укажи целое число секунд от нуля для max-age и s-maxage."),
    "HTTP-CACHE-AGE-REPEATED": (
        "Cache-Control repeats a freshness directive.", "Set each of max-age and s-maxage at most once.",
        "Срок хранения ответа задан несколько раз.", "Оставь по одной директиве max-age и s-maxage."),
    "HTTP-MIME-CONFLICT": (
        "Content-Type fields disagree about the media type.", "Send one accurate Content-Type.",
        "Указаны разные типы содержимого ответа.", "Оставь один верный заголовок Content-Type."),
    "HTTP-FRAME-CONFLICT": (
        "X-Frame-Options mixes DENY and SAMEORIGIN.", "Choose one framing policy.",
        "В X-Frame-Options одновременно заданы DENY и SAMEORIGIN.", "Оставь одно значение и согласуй его с frame-ancestors."),
    "HTTP-FRAME-ALLOW-FROM": (
        "X-Frame-Options uses obsolete ALLOW-FROM.", "Migrate the origin list to CSP frame-ancestors.",
        "X-Frame-Options использует устаревший ALLOW-FROM.", "Перенеси разрешённые источники в CSP frame-ancestors."),
    "HTTP-XSS-FILTER": (
        "The response enables a legacy browser XSS filter.", "Disable legacy filtering with 0 and use an enforcing CSP.",
        "Включён устаревший браузерный фильтр XSS.", "Укажи 0 для X-XSS-Protection и настрой CSP."),
    "HTTP-LEGACY-CROSS-DOMAIN-ALL": (
        "Legacy clients may load cross-domain policies from any location.", "Use none or restrict to the master policy.",
        "Старые клиенты могут читать политики доступа из любых каталогов.", "Задай none или master-only для X-Permitted-Cross-Domain-Policies."),
    "HTTP-TIMING-PUBLIC": (
        "Timing-Allow-Origin shares detailed resource timing with all origins.", "Limit timing data to approved origins if sensitive.",
        "Подробные замеры загрузки открыты всем источникам.", "Для закрытых метрик ограничь Timing-Allow-Origin доверенными источниками."),
}
for _feature, _label in (("camera", "камеры"), ("microphone", "микрофона"), ("geolocation", "геолокации")):
    _RULES[f"HTTP-PERMISSIONS-{_feature.upper()}"] = (
        f"Permissions-Policy uses a wildcard for {_feature}.",
        f"Limit {_feature} to trusted origins or disable it with ().",
        f"В Permissions-Policy для {_label} разрешены все источники.",
        f"Ограничь список доверенными источниками или задай {_feature}=().",
    )

GUIDANCE = {rule: (why, fix) for rule, (_, _, why, fix) in _RULES.items()}
_REFERRERS = {"no-referrer", "no-referrer-when-downgrade", "same-origin", "origin", "strict-origin",
              "origin-when-cross-origin", "strict-origin-when-cross-origin", "unsafe-url"}
_ISOLATION = {
    "cross-origin-opener-policy": ("HTTP-COOP-INVALID", {"unsafe-none", "same-origin", "same-origin-allow-popups",
                                                         "noopener-allow-popups", "restrict-properties"}),
    "cross-origin-embedder-policy": ("HTTP-COEP-INVALID", {"unsafe-none", "require-corp", "credentialless"}),
    "cross-origin-resource-policy": ("HTTP-CORP-INVALID", {"same-origin", "same-site", "cross-origin"}),
}


def check_headers(scheme: str, status: int, headers: dict[str, list[tuple[int, str]]]) -> list[Finding]:
    """Inspect validated header fields, keeping the first evidence line per issue."""
    from .http_checks import _segments

    found = {}

    def flag(rule, line):
        if rule not in found:
            message, fix, _, _ = _RULES[rule]
            severity = "medium" if rule == "HTTP-CORS-INSECURE-ORIGIN" else "low"
            found[rule] = Finding(rule, severity, "http-snapshot", line, message, fix)

    def tokens(name):
        for line, value in headers.get(name, ()):
            for part in _segments(value, ","):
                yield line, part.strip()

    refs = headers.get("referrer-policy")
    if refs:
        selected = None
        for line, token in tokens("referrer-policy"):
            if token.lower() in _REFERRERS:
                selected = line, token.lower()
        if not selected:
            flag("HTTP-REFERRER-INVALID", refs[0][0])
        elif selected[1] in {"unsafe-url", "no-referrer-when-downgrade"}:
            flag("HTTP-REFERRER-FULL", selected[0])

    for name, (rule, choices) in _ISOLATION.items():
        fields = headers.get(name)
        if not fields or all(value == "present" for _, value in fields):
            continue
        line, value = fields[0]
        if len(fields) > 1:
            flag(rule, fields[1][0])
        elif name == "cross-origin-resource-policy":
            if value not in choices:
                flag(rule, line)
        elif len(_segments(value, ",")) != 1 or value.partition(";")[0].strip() not in choices:
            flag(rule, line)

    origins = headers.get("access-control-allow-origin", ())
    credentials = headers.get("access-control-allow-credentials", ())
    if len(origins) > 1:
        flag("HTTP-CORS-MULTIPLE-ORIGINS", origins[1][0])
    elif origins and ("," in origins[0][1] or len(origins[0][1].split()) > 1):
        flag("HTTP-CORS-MULTIPLE-ORIGINS", origins[0][0])
    elif origins:
        line, origin = origins[0]
        if origin.lower().startswith(("http://", "https://")):
            try:
                parsed = urlsplit(origin)
                malformed = not parsed.hostname or parsed.username is not None or bool(parsed.path) or any(
                    char in origin for char in "?#\\")
                # Accessing port also rejects malformed port numbers.
                _ = parsed.port
            except ValueError:
                malformed = True
            if malformed:
                flag("HTTP-CORS-ORIGIN-NOT-SERIALIZED", line)
    if credentials and (len(credentials) > 1 or credentials[0][1] != "true"):
        flag("HTTP-CORS-CREDENTIALS-INVALID", credentials[-1][0])
    elif credentials:
        if len(origins) == 1:
            line, origin = origins[0]
            if origin == "*":
                flag("HTTP-CORS-CREDENTIALS-WILDCARD", line)
            if scheme == "https" and re.fullmatch(r"http://[^\s,/?#@]+", origin):
                flag("HTTP-CORS-INSECURE-ORIGIN", line)
        for name, rule in (
            ("access-control-allow-methods", "HTTP-CORS-METHODS-WILDCARD"),
            ("access-control-allow-headers", "HTTP-CORS-HEADERS-WILDCARD"),
            ("access-control-expose-headers", "HTTP-CORS-EXPOSE-WILDCARD"),
        ):
            for line, token in tokens(name):
                if token == "*":
                    flag(rule, line)
    for line, method in tokens("access-control-allow-methods"):
        if method.upper() in {"CONNECT", "TRACK", "TRACE"}:
            flag("HTTP-CORS-FORBIDDEN-METHOD", line)

    ages = set()
    for line, entry in tokens("cache-control"):
        name, sep, arg = entry.partition("=")
        name = name.strip().lower()
        if name == "no-store" and sep:
            flag("HTTP-CACHE-NO-STORE-ARGUMENT", line)
        if name in {"max-age", "s-maxage"}:
            if not re.fullmatch(r'[0-9]+|"[0-9]+"', arg.strip()):
                flag("HTTP-CACHE-AGE-INVALID", line)
            if name in ages:
                flag("HTTP-CACHE-AGE-REPEATED", line)
            ages.add(name)

    media = set()
    for line, value in tokens("content-type"):
        media.add(value.partition(";")[0].strip().lower())
        if len(media) > 1:
            flag("HTTP-MIME-CONFLICT", line)
    frames = set()
    for line, value in tokens("x-frame-options"):
        frames.add(value.lower())
        if {"deny", "sameorigin"} <= frames:
            flag("HTTP-FRAME-CONFLICT", line)
        if re.match(r"allow-from(?:\s|$)", value.lower()):
            flag("HTTP-FRAME-ALLOW-FROM", line)
    for line, value in headers.get("x-xss-protection", ()):
        if value.partition(";")[0].strip() == "1":
            flag("HTTP-XSS-FILTER", line)
    for line, value in headers.get("x-permitted-cross-domain-policies", ()):
        if value.lower() == "all":
            flag("HTTP-LEGACY-CROSS-DOMAIN-ALL", line)
    for line, value in tokens("timing-allow-origin"):
        if value == "*":
            flag("HTTP-TIMING-PUBLIC", line)
    for line, value in tokens("clear-site-data"):
        if value in {"cache", "cookies", "storage", "executionContexts", "prefetchCache", "prerenderCache", "*"}:
            flag("HTTP-CLEAR-SITE-DATA-UNQUOTED", line)
    lengths = set()
    for line, value in tokens("content-length"):
        if re.fullmatch(r"[0-9]+", value):
            lengths.add(value.lstrip("0") or "0")
            if len(lengths) > 1:
                flag("HTTP-LENGTH-CONFLICT", line)
    for line, value in tokens("transfer-encoding"):
        if value.lower() == "chunked" and "content-length" in headers:
            flag("HTTP-TRANSFER-WITH-LENGTH", line)
    if scheme == "https" and status in {301, 302, 303, 307, 308}:
        for line, value in headers.get("location", ()):
            if re.match(r"http://[^/\s?#]", value, re.IGNORECASE):
                flag("HTTP-HTTPS-REDIRECT-TO-HTTP", line)

    # Structured dictionary members use the last definition of each key.
    permissions = {}
    for line, entry in tokens("permissions-policy"):
        key, sep, value = entry.partition("=")
        if sep and key.strip() in {"camera", "microphone", "geolocation"}:
            permissions[key.strip()] = line, value.partition(";")[0].strip()
    for key, (line, value) in permissions.items():
        if value == "*":
            flag(f"HTTP-PERMISSIONS-{key.upper()}", line)
    return list(found.values())
