"""Review explicit permissions in enforcing CSP headers on HTML responses."""

import re

from .model import Finding


# Require an explicit setting to report a broad source. A default-src alone
# should not yield a cascade of findings for unrelated resource types.
_BROAD = {
    "base-uri": ("HTTP-HTML-CSP-BASE-WILDCARD", "base URLs", "базовый адрес страницы"),
    "form-action": ("HTTP-HTML-CSP-FORM-WILDCARD", "form submissions", "адрес отправки формы"),
    "object-src": ("HTTP-HTML-CSP-OBJECT-WILDCARD", "embedded objects", "источник встроенных объектов"),
    "connect-src": ("HTTP-HTML-CSP-CONNECT-WILDCARD", "outgoing connections", "адрес сетевых запросов"),
    "frame-src": ("HTTP-HTML-CSP-FRAME-WILDCARD", "child frames", "источник вложенных фреймов"),
    "worker-src": ("HTTP-HTML-CSP-WORKER-WILDCARD", "worker scripts", "источник скриптов Web Worker"),
    "style-src": ("HTTP-HTML-CSP-STYLE-WILDCARD", "stylesheets", "источник таблиц стилей"),
    "img-src": ("HTTP-HTML-CSP-IMG-WILDCARD", "images", "источник изображений"),
    "font-src": ("HTTP-HTML-CSP-FONT-WILDCARD", "fonts", "источник шрифтов"),
    "media-src": ("HTTP-HTML-CSP-MEDIA-WILDCARD", "audio and video", "источник аудио и видео"),
    "manifest-src": ("HTTP-HTML-CSP-MANIFEST-WILDCARD", "web app manifests", "источник манифеста приложения"),
}
_MESSAGES = {
    "HTTP-HTML-CSP-SCRIPT-DATA": (
        "Script sources include data: URLs.",
        "Remove data: from script sources.",
        "CSP допускает скрипты из data: URL.",
        "Убери data: из источников скриптов.",
    ),
    "HTTP-HTML-CSP-SCRIPT-BLOB": (
        "Script sources include blob: URLs.",
        "Remove blob: unless dynamic script URLs are necessary.",
        "CSP допускает скрипты из blob: URL.",
        "Убери blob: из источников скриптов, если динамические URL не нужны.",
    ),
    "HTTP-HTML-CSP-STYLE-DATA": (
        "Stylesheet sources include data: URLs.",
        "Serve stylesheets from trusted origins.",
        "CSP допускает стили из data: URL.",
        "Загружай стили с доверенных адресов.",
    ),
    "HTTP-HTML-CSP-WASM-EVAL": (
        "CSP explicitly permits WebAssembly compilation.",
        "Remove 'wasm-unsafe-eval' when WebAssembly is unnecessary.",
        "CSP явно разрешает компиляцию WebAssembly.",
        "Убери 'wasm-unsafe-eval', если WebAssembly не нужен.",
    ),
    "HTTP-HTML-CSP-MIXED-NONE": (
        "A CSP source list mixes 'none' with other sources.",
        "Use 'none' alone to block the resource.",
        "В списке источников CSP рядом с 'none' есть другие значения.",
        "Чтобы запретить загрузку, оставь только 'none'.",
    ),
    "HTTP-HTML-CSP-HASH-SIZE": (
        "A CSP source hash has the wrong digest length.",
        "Regenerate the Base64 digest for the stated algorithm.",
        "Длина хеша CSP не подходит для указанного алгоритма.",
        "Вычисли хеш заново и представь его в Base64.",
    ),
    "HTTP-HTML-CSP-TT-WILDCARD": (
        "Trusted Types accepts arbitrary policy names.",
        "List only the required policy names.",
        "В Trusted Types разрешены любые имена политик.",
        "Перечисли нужные имена политик.",
    ),
    "HTTP-HTML-CSP-TT-DUPLICATES": (
        "Trusted Types allows duplicate policy names.",
        "Remove 'allow-duplicates' and initialize each policy once.",
        "Trusted Types допускает повторное создание одноимённых политик.",
        "Убери 'allow-duplicates' и создавай каждую политику один раз.",
    ),
    "HTTP-HTML-CSP-TT-TARGET": (
        "The Trusted Types requirement lacks the 'script' token.",
        "Specify require-trusted-types-for 'script'.",
        "В require-trusted-types-for отсутствует значение 'script'.",
        "Укажи require-trusted-types-for 'script'.",
    ),
    "HTTP-HTML-CSP-SANDBOX-ORIGIN": (
        "The CSP sandbox retains origin privileges with scripts enabled.",
        "Remove allow-same-origin or disable scripts where possible.",
        "В sandbox CSP одновременно разрешены скрипты и сохранение исходного origin.",
        "По возможности убери allow-same-origin или запрети скрипты.",
    ),
    "HTTP-HTML-CSP-SANDBOX-NAVIGATION": (
        "The CSP sandbox grants unrestricted top-level navigation.",
        "Limit top-level navigation to user activation.",
        "Sandbox CSP разрешает навигацию верхнего окна без действия пользователя.",
        "Используй allow-top-navigation-by-user-activation.",
    ),
    "HTTP-HTML-CSP-SANDBOX-POPUPS": (
        "The CSP sandbox permits popups outside the sandbox.",
        "Remove allow-popups-to-escape-sandbox.",
        "Sandbox CSP разрешает всплывающие окна без наследования ограничений.",
        "Убери allow-popups-to-escape-sandbox.",
    ),
    "HTTP-HTML-CSP-REPORT-HTTP": (
        "A CSP report destination uses HTTP.",
        "Use an HTTPS reporting endpoint.",
        "В report-uri указан адрес HTTP.",
        "Переведи приём отчётов CSP на HTTPS.",
    ),
    "HTTP-HTML-CSP-REPORT-SAMPLE": (
        "CSP requests code samples in violation reports.",
        "Check the report recipient and remove 'report-sample' if unnecessary.",
        "В отчёты CSP запрошено включение фрагментов кода.",
        "Проверь получателя и убери 'report-sample', если фрагменты не нужны.",
    ),
}
for _name, (_rule, _target, _target_ru) in _BROAD.items():
    _MESSAGES[_rule] = (
        f"CSP {_name} permits arbitrary HTTPS hosts for {_target}.",
        f"Restrict {_name} to necessary origins or use 'none'.",
        f"CSP допускает любой HTTPS-хост как {_target_ru}.",
        f"Ограничь {_name} нужными адресами или укажи 'none'.",
    )
CSP_GUIDANCE = {rule: (message, fix) for rule, (_, _, message, fix) in _MESSAGES.items()}

_SOURCE_LISTS = set(_BROAD) | {
    "script-src", "script-src-elem", "script-src-attr", "style-src-elem", "style-src-attr",
    "default-src", "child-src", "frame-ancestors",
}
_REVIEWED = _SOURCE_LISTS | {"sandbox", "report-to", "report-uri", "trusted-types", "require-trusted-types-for"}
_FALLBACKS = {
    "base-uri": (), "form-action": (),
    "worker-src": ("child-src", "script-src", "default-src"),
    "frame-src": ("child-src", "default-src"),
    "style-src-elem": ("style-src", "default-src"),
    "script-src-elem": ("script-src", "default-src"),
}
_HOSTS = {"*", "https:", "https://*", "https://*:*", "http:", "http://*", "http://*:*"}
_HASH = re.compile(r"'sha(256|384|512)-([a-z0-9+/_-]+)={0,2}'")
_SPACE = re.compile(r"[ \t]+")


def _permissions(policy):
    """Yield rule, explicit grant and veto for intersecting enforcing policies."""
    for name, (rule, _, _) in _BROAD.items():
        target = "style-src-elem" if name == "style-src" else name
        chain = (target, *_FALLBACKS.get(target, ("default-src",)))
        source = next((key for key in chain if key in policy), None)
        if source:
            broad = not _HOSTS.isdisjoint(policy[source])
            yield rule, broad and source in (target, name), not broad

    for rule, target, token in (
        ("HTTP-HTML-CSP-SCRIPT-DATA", "script-src-elem", "data:"),
        ("HTTP-HTML-CSP-SCRIPT-BLOB", "script-src-elem", "blob:"),
        ("HTTP-HTML-CSP-STYLE-DATA", "style-src-elem", "data:"),
        ("HTTP-HTML-CSP-WASM-EVAL", "script-src", "'wasm-unsafe-eval'"),
    ):
        source = next((key for key in (target, *_FALLBACKS.get(target, ("default-src",))) if key in policy), None)
        tokens = policy.get(source, set())
        blocked = source is not None and token not in tokens
        if target.startswith("script"):
            if target == "script-src" and "'unsafe-eval'" in tokens:
                blocked = False
            if target == "script-src-elem" and "'strict-dynamic'" in tokens:
                blocked = True
            if "sandbox" in policy and "allow-scripts" not in policy["sandbox"]:
                blocked = True
        yield rule, token in tokens and source != "default-src", blocked

    if "trusted-types" in policy:
        tokens = policy["trusted-types"]
        for rule, token in (("HTTP-HTML-CSP-TT-WILDCARD", "*"),
                            ("HTTP-HTML-CSP-TT-DUPLICATES", "'allow-duplicates'")):
            yield rule, token in tokens, token not in tokens
    if "sandbox" in policy:
        for rule, flags in (
            ("HTTP-HTML-CSP-SANDBOX-ORIGIN", {"allow-same-origin", "allow-scripts"}),
            ("HTTP-HTML-CSP-SANDBOX-NAVIGATION", {"allow-top-navigation"}),
            ("HTTP-HTML-CSP-SANDBOX-POPUPS", {"allow-popups", "allow-popups-to-escape-sandbox"}),
        ):
            allowed = flags <= policy["sandbox"]
            yield rule, allowed, not allowed


def _configuration(policy):
    """These diagnostics describe individual directives, even in a policy list."""
    for name in _SOURCE_LISTS.intersection(policy):
        tokens = policy[name]
        if "'none'" in tokens and len(tokens) > 1:
            yield "HTTP-HTML-CSP-MIXED-NONE"
        if name.startswith(("script-", "style-")) or name == "default-src":
            for token in tokens:
                match = _HASH.fullmatch(token)
                if match and len(match[2]) != (int(match[1]) + 5) // 6:
                    yield "HTTP-HTML-CSP-HASH-SIZE"
            if "'report-sample'" in tokens and (policy.get("report-to") or policy.get("report-uri")):
                yield "HTTP-HTML-CSP-REPORT-SAMPLE"
    if "require-trusted-types-for" in policy and "'script'" not in policy["require-trusted-types-for"]:
        yield "HTTP-HTML-CSP-TT-TARGET"
    if any(url.startswith("http://") for url in policy.get("report-uri", ())):
        yield "HTTP-HTML-CSP-REPORT-HTTP"


def check_csp(headers: dict[str, list[tuple[int, str]]]) -> list[Finding]:
    """Only retain fixed diagnostic text and the first relevant header number."""
    found = {}
    blocked = set()
    for line, value in headers.get("content-security-policy", ()):
        for raw in value.lower().split(","):
            policy = {}
            for entry in raw.split(";"):
                name, *args = _SPACE.split(entry.strip(" \t"))
                if name in _REVIEWED and name not in policy:
                    policy[name] = set(args)
            if not policy:
                continue
            for rule in _configuration(policy):
                found.setdefault(rule, line)
            for rule, granted, denied in _permissions(policy):
                if granted:
                    found.setdefault(rule, line)
                if denied:
                    blocked.add(rule)
    return [
        Finding(rule, "low", "http-snapshot", found[rule], message, fix)
        for rule, (message, fix, _, _) in _MESSAGES.items()
        if rule in found and rule not in blocked
    ]
