"""Curated, value-free explanations for optional analyzers and snapshot checks."""

from dataclasses import dataclass

from .model import Finding


@dataclass(frozen=True, slots=True)
class ToolRun:
    name: str
    status: str
    inputs: int
    findings: int = 0
    reason: str = ""
    details: tuple[str, ...] = ()


# The base catalog counts only native rules enabled without --extended.
# External diagnostics are accepted by ID. Tool messages and excerpts never leave the adapter.
_RULES = {
    "RUFF-S103": (
        "medium", "A permissions change may allow unintended file access.",
        "Grant only the required owner and group permissions.",
        "Вызов chmod даёт широкие права на файл.", "Оставь только нужные права владельцу и группе."),
    "RUFF-S105": (
        "medium", "A possible password is stored as a literal.",
        "Move real credentials to a secret store and rotate exposed values.",
        "В коде может быть записан пароль.", "Если пароль настоящий, смени его и перенеси в хранилище секретов."),
    "RUFF-S106": (
        "medium", "A possible password is passed as a literal argument.",
        "Load actual credentials from a secret store and rotate exposed values.",
        "В вызов функции передана строка, похожая на пароль.",
        "Проверь аргумент. Настоящий пароль смени и загружай из хранилища секретов."),
    "RUFF-S107": (
        "medium", "A function has a possible password as its default value.",
        "Remove the credential default and require secure configuration.",
        "Для аргумента с паролем задано значение по умолчанию.",
        "Убери пароль из объявления функции. Запрашивай его из защищённой настройки."),
    "RUFF-S108": (
        "low", "A hardcoded temporary directory may be shared with other users.",
        "Review access and create private files using the tempfile module.",
        "Путь во временную папку прописан в коде. Она может быть общей.",
        "Для приватных данных создай отдельный файл или папку через tempfile."),
    "RUFF-S113": (
        "medium", "An HTTP call can wait indefinitely.",
        "Set a finite connection and read timeout and handle timeout failures.",
        "У HTTP-запроса нет ограничения по времени. При задержке он может зависнуть.",
        "Задай timeout для подключения и чтения. Обработай превышение времени ожидания."),
    "RUFF-S505": (
        "high", "A generated cryptographic key has an inadequate size.",
        "Choose a currently recommended key size for the algorithm and replace affected keys.",
        "При генерации ключа выбран слишком маленький размер.",
        "Проверь требования к алгоритму, увеличь размер и замени уже созданные слабые ключи."),
    "RUFF-S701": (
        "medium", "A Jinja environment may render HTML without automatic escaping.",
        "Enable select_autoescape for HTML templates and review intentional exceptions.",
        "В шаблонах Jinja может не работать экранирование HTML.",
        "Для HTML включи select_autoescape. Для обычного текста проверь, нужно ли экранирование."),
    "HADOLINT-DL3007": (
        "low", "A base image explicitly uses the moving latest tag.",
        "Pin a reviewed version or digest and schedule updates.",
        "Базовый образ помечен latest. При следующей сборке он может измениться.",
        "Укажи проверенную версию или хеш образа и планируй обновления."),
    "HADOLINT-DL3011": (
        "medium", "An exposed port is outside the valid range.", "Correct the EXPOSE port.",
        "В EXPOSE указан недопустимый номер порта.", "Сверь номер порта с настройками приложения."),
    "HADOLINT-DL3021": (
        "medium", "Multiple COPY sources need a directory destination.", "End the destination path with a slash.",
        "COPY переносит несколько файлов, но путь назначения не обозначен как папка.",
        "Добавь / в конец пути назначения."),
    "HADOLINT-DL3023": (
        "medium", "A build stage copies from itself.", "Select the intended earlier stage in COPY --from.",
        "Этап сборки копирует файлы из самого себя.", "Укажи в COPY --from имя нужного предыдущего этапа."),
    "HADOLINT-DL3024": (
        "medium", "Build stages share the same name.", "Use distinct names and update COPY references.",
        "Несколько этапов сборки названы одинаково.", "Дай этапам разные имена и проверь ссылки в COPY --from."),
    "HADOLINT-DL4003": (
        "medium", "Only the last CMD in a stage takes effect.", "Keep one intended CMD per stage.",
        "В одном этапе несколько CMD. Docker использует последнюю.",
        "Оставь одну нужную команду запуска в этом этапе."),
    "HADOLINT-DL4004": (
        "medium", "Only the last ENTRYPOINT in a stage takes effect.", "Keep one intended ENTRYPOINT per stage.",
        "Несколько ENTRYPOINT заменяют друг друга.", "Оставь одну точку входа для этого этапа сборки."),
    "HADOLINT-DL4006": (
        "medium", "A pipeline may hide the failure of an earlier build step.",
        "Check each step or use a shell with pipefail enabled.",
        "В RUN ошибка одной из команд перед знаком | может остаться незамеченной.",
        "Проверяй шаги отдельно или включи pipefail в оболочке с его поддержкой."),
    "CSP-EVALUATOR-MISSING-SEMICOLON": (
        "medium", "CSP directives may be missing a separator.", "Separate directives with semicolons.",
        "В политике CSP, вероятно, пропущен разделитель между директивами.",
        "Раздели директивы точкой с запятой и проверь заголовок повторно."),
    "CSP-EVALUATOR-UNKNOWN-DIRECTIVE": (
        "low", "CSP Evaluator did not recognize a directive.", "Check for typos and browser support.",
        "Google CSP Evaluator не распознал имя директивы.",
        "Проверь написание и поддержку в браузерах. Новая директива может быть неизвестна утилите."),
    "CSP-EVALUATOR-INVALID-KEYWORD": (
        "medium", "A CSP keyword appears malformed.", "Check keyword spelling and single quotes.",
        "Ключевое слово CSP записано в неподдерживаемой форме.",
        "Сверь написание и одинарные кавычки вокруг ключевых слов, например 'self'."),
    "CSP-EVALUATOR-NONCE-LENGTH": (
        "medium", "A script or style nonce is unusually short.", "Generate an unpredictable nonce for every response.",
        "Одноразовое значение nonce в CSP слишком короткое.",
        "Генерируй новое криптографически случайное значение для каждого ответа."),
    "CSP-EVALUATOR-SRC-HTTP": (
        "medium", "A CSP source uses the HTTP scheme.", "Review HTTP sources and use trusted HTTPS endpoints.",
        "В CSP разрешён источник с обычным HTTP.", "Проверь этот источник и переведи его на HTTPS."),
    "CSP-EVALUATOR-MISSING-BASE-URI": (
        "medium", "The nonce or hash policy has no base-uri restriction.",
        "Consider base-uri 'none' or explicitly list the required base origins.",
        "CSP разрешает скрипты по nonce или хешу без ограничения базового адреса страницы.",
        "Если тег base не нужен, добавь base-uri 'none'. Иначе укажи нужные источники."),
    "CSP-EVALUATOR-MISSING-SCRIPT-SRC": (
        "medium", "The CSP lacks a script source restriction.",
        "Review script sources and configure script-src or an appropriate default-src.",
        "Заголовок CSP есть, но он не ограничивает источники скриптов.",
        "Укажи нужные источники в script-src или задай ограничивающий default-src."),
    "CSP-EVALUATOR-MISSING-OBJECT-SRC": (
        "low", "The CSP lacks an object source restriction.",
        "Use object-src 'none' if embedded objects are unnecessary.",
        "В CSP нет ограничения источников для встроенных объектов.",
        "Если приложение не использует встроенные объекты, добавь object-src 'none'."),
    "MDN-REFERRER-POLICY-INVALID": (
        "low", "The response has an unrecognized Referrer-Policy value.",
        "Check the header syntax and choose a supported referrer policy.",
        "В Referrer-Policy нет распознанного правила передачи адреса страницы.",
        "Проверь написание значения. Для обычного сайта подойдёт strict-origin-when-cross-origin."),
    "MDN-REFERRER-POLICY-SHARING": (
        "low", "MDN identifies a less private referrer policy.",
        "Check which information external destinations need and limit the referrer accordingly.",
        "При переходе на другой сайт браузер может передавать больше сведений об адресе страницы, чем нужно.",
        "Проверь, что нужно аналитике. Рассмотри strict-origin-when-cross-origin или no-referrer."),
    "MDN-COOP-INVALID": (
        "low", "The Cross-Origin-Opener-Policy field is invalid or repeated.",
        "Use a single supported policy and test external login windows.",
        "Браузер может проигнорировать Cross-Origin-Opener-Policy из-за значения или дубликата.",
        "Оставь один корректный заголовок и проверь вход через всплывающие окна."),
    "MDN-COEP-INVALID": (
        "low", "The Cross-Origin-Embedder-Policy field is invalid or repeated.",
        "Review duplicate headers and the required external resource behavior.",
        "В Cross-Origin-Embedder-Policy есть ошибка или заголовок повторяется.",
        "Проверь значение и повторы. Перед изменением протестируй загрузку внешних ресурсов."),
    "MDN-CORP-INVALID": (
        "low", "The Cross-Origin-Resource-Policy value was not recognized.",
        "Check which origins may load this resource and specify one supported value.",
        "Политика доступа к ресурсу Cross-Origin-Resource-Policy записана некорректно.",
        "Уточни, кто должен загружать ресурс. Выбери одно значение из same-origin, same-site и cross-origin."),
    "SITE-TLS-RENEWAL": (
        "low", "The certificate on this HTTPS connection expires within 14 days.",
        "Check scheduled renewal and verify the replacement certificate.",
        "До окончания действия сертификата HTTPS осталось не больше 14 дней.",
        "Проверь автоматическое продление. Короткий срок сам по себе не означает ошибку."),
    "EXT-SSH-LOGIN-GRACE-UNLIMITED": (
        "medium", "LoginGraceTime is zero, so unauthenticated connections have no login deadline.",
        "Choose a finite deadline suitable for the authentication flow.",
        "LoginGraceTime равен нулю. SSH не ограничивает время на вход.",
        "Установи конечное время с запасом на обычный вход и второй фактор."),
    "EXT-SSH-HIGH-AUTH-TRIES": (
        "low", "MaxAuthTries permits more than the OpenSSH default of six attempts per connection.",
        "Check agent key selection before reducing this limit.",
        "MaxAuthTries разрешает больше шести попыток входа за одно соединение.",
        "Проверь, зачем нужен повышенный лимит. Учти количество ключей в SSH-агенте."),
    "EXT-DOCKER-UNHEALTHY": (
        "medium", "Docker reports the configured health check as unhealthy.",
        "Review the health check and service diagnostics locally.",
        "Контейнер запущен, но его собственная проверка работоспособности завершается ошибкой.",
        "Проверь состояние приложения и параметры HEALTHCHECK в этом контейнере."),
    "EXT-DOCKER-LOGGING-NONE": (
        "low", "Docker logging is disabled for this container.",
        "Verify that another system collects logs or configure a logging driver.",
        "Docker не сохраняет журналы контейнера. Выбран драйвер none.",
        "Проверь, собираются ли журналы отдельно. Если нет, настрой драйвер журналирования."),
    "EXT-DOCKER-OOM-NO-LIMIT": (
        "medium", "OOM protection is explicitly disabled without a container memory limit.",
        "Review memory needs, set an appropriate limit and restore OOM handling.",
        "У контейнера нет лимита памяти и отключена обработка её нехватки.",
        "Оцени потребление, задай лимит памяти и верни штатную обработку её нехватки."),
}


def make_finding(rule, path, line):
    severity, message, fix, _, _ = _RULES[rule]
    return Finding(rule, severity, path, line, message, fix)


def rule_ids(prefix):
    return [rule for rule in _RULES if rule.startswith(prefix)]


def russian_help(rule):
    return _RULES[rule][3:] if rule in _RULES else None
