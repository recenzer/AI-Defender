"""Plain-language summaries of optional engines and untrusted, pre-existing reports."""

from .nuclei_report import HEADERS
from .secrets import redact_credentials


TOOL_NAMES = {"linux_inventory": "Пакеты в Docker", "osv": "Зависимости · OSV-Scanner", "ruff": "Ruff · Python", "hadolint": "Hadolint · Dockerfile", "csp": "Google CSP Evaluator",
              "ssh_limits": "Лимиты входа SSH", "docker_runtime": "Состояние и настройки Docker",
              "session_cookies": "Сессионные cookie", "header_presence": "Дополнительные заголовки", "connection": "HTTPS",
              "nuclei": "Модуль Nuclei", "mdn": "MDN HTTP Observatory",
              "zizmor": "GitHub Actions · zizmor", "trivy": "Образы контейнеров · Trivy",
              "deployment": "Файлы сборки и архивы"}
_REASON = {
    "osv_linux_inventory": "Не удалось прочитать системный список установленных пакетов. Проверь доступ к нему.",
    "osv_linux_unsupported": "Эта версия дистрибутива пока не поддерживается для проверки CVE. "
                             "Сверь пакеты с бюллетенями поставщика ОС.",
    "osv_linux_empty": "Системный список не содержит распознанных установленных пакетов.",
    "osv_no_lock": "Нет файлов с точными версиями зависимостей. Выбери папку с lock-файлом или "
                   "requirements.txt с зафиксированными версиями.",
    "osv_empty": "В подходящих файлах нет пакетов для проверки.",
    "osv_partial": "Некоторые зависимости или файлы пропущены. Проверь форматы и точность версий.",
    "osv_database": "Нет локальной базы для части или всех экосистем проекта. Подготовь базы и повтори сканирование.",
    "osv_stale": "База старше 14 дней или её дата неизвестна. Обнови базы отдельно от скана.",
    "osv_result": "Сканер вернул неполный список пакетов. Сохранились полученные совпадения.",
    "osv_ubuntu_database": "Не удалось прочитать локальную базу Ubuntu. Обнови её отдельно от скана.",
    "osv_ubuntu_limit": "Часть базы Ubuntu превысила лимит обработки. Покрытие этой проверки неполное.",
    "transport": "Не удалось получить сведения об используемом TLS и сроке сертификата.",
    "no_files": "Нет подходящих файлов.",
    "no_workflows": "В папке нет YAML GitHub Actions для проверки.",
    "no_image_archives": "В папке нет сохранённых архивов Docker или OCI (.tar). Выбери папку с архивом образа.",
    "deployment_partial": "Часть файлов сборки или архивов больше лимита, недоступна или требует отдельного разбора.",
    "trivy_database": "Нет подходящей локальной базы Trivy. Подготовь или обнови её отдельно от скана.",
    "trivy_stale": "База Trivy старше 14 дней. Совпадения показаны, но для актуальной проверки обнови базу.",
    "trivy_no_inventory": "В одном или нескольких образах Trivy не распознал список пакетов.",
    "trivy_os_eol": "В одном или нескольких образах закончилась поддержка ОС. База может не содержать новые CVE.",
    "trivy_java_database": "Нет локального индекса Java. Остались совпадения по ОС и другим распознанным пакетам.",
    "trivy_scan_failed": "Trivy не смог разобрать один или несколько образов. Возможна нехватка локальной базы Java.",
    "image_format": "Один или несколько архивов не прочитаны. Проверь, что каждый архив Docker или OCI содержит один образ.",
    "missing": "Утилита отсутствует. Проверь комплект tools рядом с программой.",
    "site_tool_optional": "Дополнительный анализатор не установлен. Основные проверки сайта доступны.",
    "platform": "Для этого инструмента нужна сборка Windows x64.",
    "untrusted": "Файл утилиты не прошёл проверку целостности или пути. Запуск отменён.",
    "input_limit": "Не все файлы поместились в лимит. Выбери папку поменьше.",
    "syntax": "Часть файлов не удалось разобрать. Проверь синтаксис.",
    "bad_output": "Не удалось прочитать ответ инструмента.",
    "failed": "Утилита завершилась с ошибкой. Проверь установку.",
    "timeout": "Утилита превысила время ожидания.",
    "memory_limit": "Анализатор остановлен по лимиту памяти (768 МиБ). Результат неполный.",
    "output_limit": "Ответ утилиты превысил лимит.",
    "node": "Для анализа CSP нужен Node.js 24 или новее.",
    "no_session": "В ответе нет cookie с выбранными именами. Вход не проверялся.",
    "no_csp": "В ответе нет действующей политики CSP для разбора.",
    "not_html": "Проверка рассчитана на HTML-страницу.",
    "multiple_policies": "Получено несколько политик CSP. Их совместное действие оценивают только встроенные правила.",
    "ssh_fields": "Для полного результата нужны значения LoginGraceTime и MaxAuthTries.",
    "docker_fields": "Не для всех контейнеров известны лимит памяти, обработка её нехватки, драйвер журнала и состояние.",
    "no_containers": "Нет запущенных контейнеров.",
}
_FACT_NAMES = {
    "tls": "TLS и сертификат", "domain": "Домен и DNS", "software": "Технологии",
    "public_files": "Публичные файлы", "other": "Другие записи info",
}


def _header_names(keys):
    return ", ".join(HEADERS[key] for key in HEADERS if key in keys)


def tool_summary(tools, *, heading="Расширенные проверки"):
    rows = []
    for tool in tools:
        name = TOOL_NAMES[tool.name]
        if tool.name == "linux_inventory":
            label = "проверка неполная" if tool.status == "incomplete" else "проверено"
            rows.append(f"{name} · {label}. Инвентарей контейнеров прочитано {tool.inputs}.")
            rows.extend(redact_credentials(detail) for detail in tool.details)
        elif tool.name == "osv":
            label = {"completed": "проверено", "incomplete": "проверка неполная", "skipped": "пропущено"}[tool.status]
            count_label = "Версий в выводе" if tool.reason == "osv_result" else "Версий проверено"
            rows.append(f"{name} · {label}. {count_label} {tool.inputs}, совпадений {tool.findings}.")
            if tool.reason:
                rows.append(_REASON.get(tool.reason, _REASON["failed"]))
            for detail in tool.details:
                ecosystem, date = detail.split(": ", 1)
                state = {"missing": "нет базы", "unknown": "дата неизвестна"}.get(date, date)
                rows.append(f"База {ecosystem} · {state}.")
            if tool.findings and any(detail.startswith("Ubuntu:") for detail in tool.details):
                rows.append("В базе Ubuntu есть записи, по которым оценка ещё идёт. Статус пакета указан в бюллетене Ubuntu.")
        elif tool.name == "trivy":
            label = {"completed": "проверено", "incomplete": "проверка неполная", "skipped": "пропущено"}[tool.status]
            rows.append(f"{name} · {label}. Архивов проверено {tool.inputs}, совпадений {tool.findings}.")
            if tool.reason:
                rows.append(_REASON.get(tool.reason, _REASON["failed"]))
            if tool.details:
                rows.append(f"База Trivy · {tool.details[0]}.")
        elif tool.status != "completed":
            label = "не завершено" if tool.status == "incomplete" else "пропущено"
            extra = f" Проверено {tool.inputs}." if tool.inputs else ""
            rows.append(f"{name} · {label}. {_REASON.get(tool.reason, _REASON['failed'])}{extra}")
        elif tool.name == "header_presence":
            if tool.details:
                rows.append(f"Для справки · отсутствуют {_header_names(tool.details)}. "
                            "Нужны ли они, зависит от функций страницы.")
            else:
                rows.append(f"Дополнительные заголовки · найдены все {tool.inputs}. Значения не оценивались.")
        elif tool.name == "session_cookies":
            rows.append(f"Совпадений по именам cookie · {tool.inputs}, замечаний {tool.findings}. "
                        "Проверь, относятся ли они к сеансу. Вход не выполнялся.")
        elif tool.name == "connection":
            version, expires, days = tool.details
            rows.append(f"HTTPS · TLS {version}. Сертификат действует до {expires} (UTC), полных дней осталось {days}.")
        elif tool.name == "nuclei":
            facts = set(tool.details)
            labels = {"camera-off": "камера", "microphone-off": "микрофон", "geolocation-off": "геолокация"}
            disabled = ", ".join(label for key, label in labels.items() if key in facts)
            rows.append(f"{name} · разобрано полей {tool.inputs}.")
            if disabled:
                rows.append(f"В Permissions-Policy явно отключены {disabled}.")
            if "report-only" in facts:
                rows.append("Есть CSP в режиме отчётов. Этот заголовок сам не блокирует ресурсы.")
            if "subdomains" in facts:
                rows.append("HSTS распространяется на поддомены через includeSubDomains.")
            if "no-store" in facts:
                rows.append("Cache-Control содержит no-store.")
        elif tool.name == "mdn":
            rows.append(f"{name} · проверено заголовков {tool.inputs}, замечаний {tool.findings}.")
        elif tool.name == "csp":
            rows.append(f"{name} · замечаний {tool.findings}.")
        else:
            unit = {"ssh_limits": "настроек", "docker_runtime": "контейнеров"}.get(tool.name, "файлов")
            rows.append(f"{name} · проверено {unit} {tool.inputs}, замечаний {tool.findings}.")
    return heading + "\n" + "\n".join(rows)


def _report_nuclei(data):
    """Render a summary using only controlled categories, counters and source line numbers."""
    title = "Отчёт разобран"
    if data["incomplete"]:
        title = "Разбор неполный"
    elif data["review_count"]:
        title = "Есть что проверить"
    summary = (f"Совпадений {data['matches']}   ·   Разобрать {data['review_count']}   ·   "
               f"Заголовки {data['header_count']}   ·   Для справки {data['fact_count']}")
    blocks = []
    if data["incomplete"]:
        codes = {entry["code"] for entry in data["input_gaps"]}
        notes = []
        if "count_mismatch" in codes:
            notes.append(f"В итоге указано {data['announced']}, прочитано {data['matches']}.")
        if "no_records" in codes:
            notes.append("Не нашлось записей Nuclei. Проверь, что скопирован вывод программы.")
        if "missing_summary" in codes:
            notes.append("Нет итоговой строки Nuclei. Возможно, скопирована только часть текста.")
        if "scanner_error" in codes:
            notes.append("В исходном отчёте есть сообщение об ошибке Nuclei.")
        if "report_limit" in codes:
            notes.append("Достигнут лимит объёма разбора.")
        if "mixed_formats" in codes:
            notes.append("В тексте смешаны JSONL и обычный вывод. Открой отчёты по отдельности.")
        if "multiple_summaries" in codes:
            notes.append("Текст содержит несколько итогов. Открой отчёты по отдельности.")
        if data["malformed"]:
            notes.append(f"Не удалось прочитать строк {data['malformed']}.")
        blocks.append("Не удалось проверить\n" + " ".join(notes or ["Проверь целостность исходного отчёта."]))
    levels = ", ".join(f"{key} {count}" for key, count in data["by_severity"].items() if count)
    if levels:
        blocks.append(f"Уровни Nuclei · {levels}\n"
                      "Совпадения сами по себе не доказывают взлом. Уровень info означает справочную запись.")
    for item in data["review"]:
        source = ", ".join(map(str, item["lines"]))
        line = f"Строки исходного отчёта · {source}" + (" и другие" if item["count"] > len(item["lines"]) else "")
        if item["kind"] == "script_inline":
            blocks.append("Что проверить сначала · CSP\n"
                          "В показанной политике 'unsafe-inline' разрешает встроенный JavaScript. "
                          "Если на страницу попадёт чужой код, браузер может его выполнить.\n"
                          "Как исправить   Перенеси скрипты в файлы или разрешай нужные блоки по nonce либо хешу. "
                          "Перед ужесточением политики проверь вход и оплату на стенде.\n" + line)
        elif item["kind"] == "csp_review":
            blocks.append("Проверь политику CSP\nПо этой записи нельзя подтвердить разрешение встроенных скриптов. "
                          "Сверь все действующие заголовки CSP одной страницы.\n" + line)
        else:
            blocks.append(f"Nuclei · {item['severity']} · совпадений {item['count']}\n"
                          "Открой исходный отчёт и проверь контекст. AI-Defender не повторял проверку.\n" + line)
    headers = data["missing_headers"]
    if headers:
        advice = []
        if "permissions-policy" in headers:
            advice.append("Для Permissions-Policy уточни, какие функции браузера нужны сайту.")
        if any(key.startswith("cross-origin-") for key in headers):
            advice.append("Строгая изоляция может помешать входу через другие сайты и загрузке внешних ресурсов.")
        blocks.append("Заголовки, которых Nuclei не увидел\n" + _header_names(headers) +
                      ".\nОтсутствие каждого из них оценивай отдельно. " + " ".join(advice))
    if data["facts"]:
        groups = [f"{label} {data['facts'][key]}" for key, label in _FACT_NAMES.items() if key in data["facts"]]
        text = "Для справки\n" + "   ·   ".join(groups)
        if data["tls_versions_observed"]:
            text += "\nВ отчёте отмечены версии TLS " + ", ".join(data["tls_versions_observed"]) + "."
        blocks.append(text)
    if not data["matches"] and not data["incomplete"]:
        blocks.append("В итоговой строке Nuclei указано ноль совпадений.")
    notes = ["Разобран только переданный текст. Адреса и исходные значения в сводку не попадают."]
    if data["interactsh_mentioned"]:
        notes.append("В исходном запуске указан сервис Interactsh. Эта строка не доказывает, что он получил данные.")
    if data["warnings"]:
        notes.append(f"Предупреждений самой утилиты {data['warnings']}.")
    if not data["has_completion_summary"] and not data["incomplete"]:
        notes.append("В JSONL подсчитаны полученные записи. Завершение исходной проверки неизвестно.")
    blocks.append("О разборе\n" + " ".join(notes))
    return title, summary, "\n\n".join(blocks)
