"""Review literal HTML attributes offline."""

import base64
from html.parser import HTMLParser
import re

from .model import Finding


_RULES = {
    "SCRIPT_HTTP": (
        "medium", "Script source uses HTTP.",
        "Load scripts over HTTPS.",
        "Скрипт загружается по HTTP.",
        "Укажи HTTPS-адрес скрипта.",
    ),
    "STYLE_HTTP": (
        "medium", "Stylesheet uses HTTP.",
        "Use HTTPS for stylesheets.",
        "Таблица стилей подключена по HTTP.",
        "Подключи стили по HTTPS.",
    ),
    "FRAME_HTTP": (
        "medium", "Embedded frame uses HTTP.",
        "Embed an HTTPS document.",
        "Адрес фрейма начинается с HTTP.",
        "Встрой документ по HTTPS.",
    ),
    "OBJECT_HTTP": (
        "medium", "Object data uses HTTP.",
        "Use HTTPS for embedded objects.",
        "Данные объекта доступны по HTTP.",
        "Переведи встроенный объект на HTTPS.",
    ),
    "EMBED_HTTP": (
        "medium", "Embedded content uses HTTP.",
        "Serve embedded content over HTTPS.",
        "Элемент embed загружает данные по HTTP.",
        "Используй HTTPS в src.",
    ),
    "FORM_HTTP": (
        "medium", "Form destination uses HTTP.",
        "Submit the form over HTTPS.",
        "Форма отправляет данные по HTTP.",
        "Укажи HTTPS в action.",
    ),
    "SUBMIT_HTTP": (
        "medium", "Submit control overrides the destination with HTTP.",
        "Use HTTPS in formaction.",
        "Кнопка меняет адрес отправки на HTTP.",
        "Исправь formaction на HTTPS.",
    ),
    "BASE_HTTP": (
        "medium", "Document base uses HTTP.",
        "Use a relative or HTTPS base.",
        "Базовый адрес документа задан через HTTP.",
        "Переведи base на HTTPS или используй относительный путь.",
    ),
    "REFRESH_HTTP": (
        "medium", "Meta refresh redirects to HTTP.",
        "Redirect to an HTTPS destination.",
        "Страница перенаправляет посетителя на HTTP.",
        "Замени адрес перехода в refresh на HTTPS.",
    ),
    "PASSWORD_GET": (
        "medium", "Named password field belongs to a GET form.",
        "Use POST over HTTPS for passwords.",
        "Пароль может попасть в URL при отправке формы.",
        "Отправляй пароль методом POST по HTTPS.",
    ),
    "PASSWORD_VALUE": (
        "medium", "Password field contains a preset value.",
        "Leave the password field empty.",
        "В HTML задано начальное значение пароля.",
        "Удали значение из разметки и смени пароль, если он настоящий.",
    ),
    "URL_PASSWORD": (
        "medium", "URL embeds a password.",
        "Remove credentials from the URL.",
        "В адрес встроен пароль.",
        "Убери учётные данные из URL и смени пароль.",
    ),
    "SANDBOX_ORIGIN": (
        "medium", "Sandbox permits scripts and same-origin access for local content.",
        "Isolate the frame on another origin or remove one permission.",
        "Локальному фрейму разрешены скрипты и доступ к своему источнику.",
        "Убери одно разрешение или изолируй фрейм на другом источнике.",
    ),
    "SANDBOX_POPUPS": (
        "low", "Sandbox permits unrestricted popup windows.",
        "Keep popups sandboxed.",
        "Всплывающие окна могут выйти из ограничений фрейма.",
        "Удали allow-popups-to-escape-sandbox.",
    ),
    "SANDBOX_NAVIGATION": (
        "low", "Frame can navigate the top page without activation.",
        "Require user activation for top navigation.",
        "Фрейм может сменить верхнюю страницу без действия пользователя.",
        "Замени разрешение на allow-top-navigation-by-user-activation.",
    ),
    "OPENER": (
        "low", "External blank link explicitly requests opener access.",
        "Use noopener for external windows.",
        "Внешней ссылке явно разрешён доступ к opener.",
        "Замени opener на noopener.",
    ),
    "REFERRER": (
        "low", "Markup requests full URL referrers.",
        "Use strict-origin-when-cross-origin or no-referrer.",
        "Политика допускает передачу полного URL в Referer.",
        "Используй strict-origin-when-cross-origin или no-referrer.",
    ),
    "META_ANCESTORS": (
        "medium", "Meta CSP cannot enforce frame-ancestors.",
        "Send frame-ancestors in a CSP response header.",
        "Браузер игнорирует frame-ancestors в meta.",
        "Задай frame-ancestors в HTTP-заголовке CSP.",
    ),
    "META_SANDBOX": (
        "medium", "Meta CSP cannot enforce sandbox.",
        "Send sandbox in a CSP response header.",
        "Директива sandbox не работает в meta.",
        "Перенеси sandbox в заголовок CSP.",
    ),
    "META_REPORT_ONLY": (
        "low", "Meta cannot set a report-only CSP.",
        "Send the report-only policy as a response header.",
        "Через meta нельзя включить режим отчётов CSP.",
        "Настрой заголовок Content-Security-Policy-Report-Only на сервере.",
    ),
    "META_FRAME_OPTIONS": (
        "medium", "Meta cannot enforce X-Frame-Options.",
        "Set framing restrictions in response headers.",
        "X-Frame-Options в meta не запрещает встраивание.",
        "Настрой защиту от встраивания в HTTP-заголовках.",
    ),
    "META_HSTS": (
        "medium", "Meta cannot enable HSTS.",
        "Send HSTS over HTTPS in the response headers.",
        "HSTS в meta не включает защиту.",
        "Настрой Strict-Transport-Security в ответе HTTPS.",
    ),
    "INTEGRITY": (
        "medium", "Integrity metadata has no supported digest of the expected length.",
        "Regenerate the integrity hash from the trusted resource.",
        "В integrity нет поддерживаемой суммы нужной длины.",
        "Вычисли хеш по доверенной версии ресурса.",
    ),
    "META_REPORT_URI": (
        "low", "Meta CSP cannot configure report-uri.",
        "Configure reporting in CSP response headers.",
        "Директива report-uri игнорируется в meta.",
        "Настрой отправку отчётов в заголовке CSP.",
    ),
    "PING_HTTP": (
        "low", "Link requests HTTP click tracking.",
        "Remove ping or use HTTPS.",
        "Ссылка отправляет уведомление о клике по HTTP.",
        "Удали ping или используй HTTPS.",
    ),
}
HTML_GUIDANCE = {"SRC.HTML." + key: values[3:] for key, values in _RULES.items()}

_RESOURCE = {
    "script": ("src", "SCRIPT_HTTP"), "iframe": ("src", "FRAME_HTTP"),
    "object": ("data", "OBJECT_HTTP"), "embed": ("src", "EMBED_HTTP"),
    "form": ("action", "FORM_HTTP"), "base": ("href", "BASE_HTTP"),
}
_META = {
    "content-security-policy-report-only": "META_REPORT_ONLY",
    "x-frame-options": "META_FRAME_OPTIONS",
    "strict-transport-security": "META_HSTS",
}
_CSP = {"frame-ancestors": "META_ANCESTORS", "sandbox": "META_SANDBOX", "report-uri": "META_REPORT_URI"}
_PASSWORD_URL = re.compile(r"^(?:https?:)?//[^/?#@\s:]*:[^/?#@\s]+@[^/?#@\s]", re.I)


def _literal(value):
    return not any(marker in value for marker in ("{{", "{%", "<%", "<?", "$" + "{", "[["))


def _digest(token):
    algorithm, _, encoded = token.partition("?")[0].partition("-")
    size = {"sha256": 32, "sha384": 48, "sha512": 64}.get(algorithm)
    if not size or len(encoded) > 88:
        return False
    try:
        return len(base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)) == size
    except ValueError:
        return False


class _Review(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.path = path
        self.findings = []
        self.get_form = False
        self.external_base = False

    def flag(self, key):
        severity, message, fix, _, _ = _RULES[key]
        self.findings.append(Finding("SRC.HTML." + key, severity, self.path, self.getpos()[0], message, fix))

    def handle_endtag(self, tag):
        if tag == "form":
            self.get_form = False

    def handle_starttag(self, tag, attrs):
        # The first instance of a duplicate HTML attribute wins.
        fields = {key: (value or "").strip() for key, value in reversed(attrs)}
        get = fields.get
        rel = set(get("rel", "").lower().split())
        kind = get("type", "").lower()
        resource = _RESOURCE.get(tag)
        if tag == "link" and "stylesheet" in rel:
            resource = ("href", "STYLE_HTTP")
        if tag == "iframe" and "srcdoc" in fields:
            resource = None
        if (tag == "button" and kind in {"", "submit"}) or (tag == "input" and kind in {"submit", "image"}):
            resource = ("formaction", "SUBMIT_HTTP")
        if resource and get(resource[0], "").lower().startswith("http://"):
            self.flag(resource[1])
        if any(_PASSWORD_URL.match(value) and _literal(value) for key, value in fields.items()
               if key in {"href", "src", "action", "formaction"} or (tag == "object" and key == "data")):
            self.flag("URL_PASSWORD")
        if tag == "base" and "href" in fields:
            self.external_base |= bool(re.match(r"^(?:[a-z]+:|//)", get("href"), re.I)) or not _literal(get("href"))
        if tag == "form":
            self.get_form = get("method", "").lower() in {"", "get"}
        if tag == "input" and kind == "password":
            if self.get_form and get("name") and "disabled" not in fields and "form" not in fields:
                self.flag("PASSWORD_GET")
            if get("value") and _literal(get("value")):
                self.flag("PASSWORD_VALUE")
        if tag == "iframe" and "sandbox" in fields:
            tokens = set(get("sandbox").lower().split())
            src = get("src", "")
            local = "srcdoc" in fields or src.lower() == "about:blank" or (
                not self.external_base and _literal(src) and not re.match(r"^(?:[a-zA-Z][\w+.-]*:|[/\\]{2})", src))
            if local and {"allow-scripts", "allow-same-origin"} <= tokens:
                self.flag("SANDBOX_ORIGIN")
            if {"allow-popups", "allow-popups-to-escape-sandbox"} <= tokens:
                self.flag("SANDBOX_POPUPS")
            if "allow-top-navigation" in tokens:
                self.flag("SANDBOX_NAVIGATION")
        if tag in {"a", "area"} and get("href"):
            if (get("target", "").lower() == "_blank" and "opener" in rel
                    and not rel.intersection({"noopener", "noreferrer"})
                    and re.match(r"^(?:https?:)?//", get("href"), re.I)):
                self.flag("OPENER")
            if any(url.lower().startswith("http://") for url in get("ping", "").split()):
                self.flag("PING_HTTP")
        if tag in {"a", "area", "img", "iframe", "script", "link"} and get("referrerpolicy", "").lower() == "unsafe-url":
            self.flag("REFERRER")
        if (resource and resource[1] in {"SCRIPT_HTTP", "STYLE_HTTP"} and get(resource[0])
                and get("integrity") and _literal(get("integrity"))
                and not any(map(_digest, get("integrity").split()))):
            self.flag("INTEGRITY")
        if tag == "meta" and get("content"):
            directive = get("http-equiv", "").lower()
            content = get("content").lower()
            if directive in _META:
                self.flag(_META[directive])
            elif directive == "content-security-policy":
                names = {part.split()[0] for part in content.split(";") if part.strip()}
                for name, rule in _CSP.items():
                    if name in names:
                        self.flag(rule)
            elif directive == "refresh" and re.match(r"""^\d+(?:\.\d+)?\s*[;,]\s*(?:url\s*=\s*)?['"]?http://""", content):
                self.flag("REFRESH_HTTP")
            if get("name", "").lower() == "referrer" and content == "unsafe-url":
                self.flag("REFERRER")


def scan_html(path, text, report_gaps=False):
    parser = _Review(path)
    try:
        parser.feed(text)
        parser.close()
    except (AssertionError, ValueError):
        if report_gaps:
            parser.findings.append(Finding("SCAN.INPUT.INCOMPLETE", "medium", path, parser.getpos()[0],
                                           "HTML parsing stopped early.", "Check the document syntax and scan again."))
    return parser.findings
