"""Create plain-text Windows reports suitable for display or copying."""

from collections import Counter
from dataclasses import dataclass
import re

from .guidance_ru import _DETAILS, _LEVEL, _SERVER_DETAILS, _SERVER_ISSUES
from .image_audit import coalesce_dependencies
from .model import DependencyFinding, SEVERITY
from .scan import Scan
from .secrets import redact_credentials
from .server_check import ServerReport, ServerTarget
from .tool_reports import TOOL_NAMES, tool_summary
from .tool_rules import russian_help


_SECTIONS = {"web": "Сайт", "ssh": "SSH", "docker": "Docker"}
_SERVER_GAPS = {"SSH-SNAPSHOT-INCOMPLETE", "CONTAINER-SNAPSHOT-INCOMPLETE"}
_FILE_ONLY = {
    "CFG-PACKAGE-UNVERIFIED-HOST", "CFG-PIP-MULTIPLE-INDEXES", "CFG-DOCKER-DAEMON-TCP-WITHOUT-CLIENT-TLS",
    "secret.credential-in-path",
}
_GAP_HELP = {
    "AGENT.CONFIG.UNINSPECTED": "Проверь формат и размер настроек агента.",
    "SCAN.INPUT.ENCODING": "Для проверки нужна копия текста в UTF-8.",
    "SCAN.INPUT.SIZE": "Файл больше 1 МиБ. Проверь его отдельно.",
    "SCAN.INPUT.READ": "Проверь доступ к файлу и повтори запуск на неизменяемой копии.",
}


def _show_path(path: str) -> str:
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in redact_credentials(path))


def _title(incomplete, findings):
    if incomplete:
        return "Проверка неполная"
    return "Есть замечания" if findings else "Замечаний по текущим правилам нет"


def _sources(item):
    return " · ".join("Встроенная проверка" if source == "builtin" else
                      {"osv": "OSV-Scanner", "trivy": "Trivy", "zizmor": "zizmor"}.get(source, TOOL_NAMES.get(source, source))
                      for source in item.sources)


def _evidence(item):
    if isinstance(item, DependencyFinding):
        return "Совпадение версии пакета с бюллетенем. Проверь применимость к своему приложению."
    if item.rule.endswith("_REVIEW"):
        return "Нужна ручная проверка контекста."
    if item.rule.startswith("HTTP-"):
        return "Наблюдение по полученному HTTPS-ответу."
    if item.rule.startswith(("SSH-SNAPSHOT-", "CONTAINER-", "WORKLOAD-")):
        return "Наблюдение по полученным настройкам."
    if item.rule.startswith("CFG-"):
        return "Наблюдение по файлу конфигурации."
    return ""


def _finding_text(item, where, guidance):
    message, fix = russian_help(item.rule) or guidance.get(item.rule, (item.message, item.remediation))
    if item.rule in {"CFG-COMPOSE-SENSITIVE-PORT-PUBLISHED", "CONTAINER-SENSITIVE-PORT-PUBLISHED"}:
        match = re.search(r"commonly used by (.+?) (?:on a non-loopback|beyond loopback)", item.message)
        if match:
            message = f"Опубликован порт, который обычно использует {match[1]}. Проверь, кому он доступен."
    evidence = _evidence(item)
    qualification = f"Основание · {evidence}\n" if evidence else ""
    sources = _sources(item)
    if sources:
        qualification += f"Источники · {sources}\n"
    return (f"{_LEVEL[item.severity]}  ·  {where}\n{message}\n{qualification}"
            f"Как исправить   {fix}\n{item.rule}")


@dataclass(frozen=True, slots=True)
class ReportGroup:
    label: str
    caption: str
    rows: tuple[str, ...]
    full: tuple[str, ...]


class DependencyGroup(ReportGroup):
    __slots__ = ()


_DEPENDENCY_OBSERVATIONS = {
    "lock": "Версия в lock-файле или списке фиксированных зависимостей",
    "image": "Пакет в сохранённом образе",
    "container": "Установленный системный пакет в наблюдавшемся контейнере",
    "host": "Установленный системный пакет на сервере по SSH",
}


def _dependency_evidence(item):
    return "".join(
        "\n" + label + " · " + ", ".join(sorted({_show_path(path) for source, path in item.evidence_locations
                                                  if source == kind}))
        for kind, label in _DEPENDENCY_OBSERVATIONS.items()
        if any(source == kind for source, _ in item.evidence_locations)
    )


def compare_cve_evidence(project, running):
    """Match findings only after the user associates the two scans."""
    def by_identity(items, kinds):
        matches = {}
        for item in items:
            if not isinstance(item, DependencyFinding) or not any(kind in kinds for kind, _ in item.evidence_locations):
                continue
            cve = item.rule.removeprefix("OSV-").removeprefix("TRIVY-")
            if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve):
                continue
            if any("[redacted" in value for value in (item.package, item.version)):
                continue
            matches.setdefault((cve, item.ecosystem, item.package, item.version), []).append(item)
        return matches

    from_project = by_identity(project, {"lock", "image"})
    from_running = by_identity(running, {"container"})
    blocks = [
        "Совпадения CVE между проектом и Docker\n"
        "Источники сопоставлены по выбранной связи проекта с сервером и по точному совпадению CVE, экосистемы, "
        "пакета и версии. Происхождение запущенного образа этим сравнением не проверялось."
    ]
    matched = from_project.keys() & from_running.keys()
    for key in sorted(matched):
        items = coalesce_dependencies([*from_project[key], *from_running[key]])
        group = _dependency_group(items)
        identity = key[0]
        blocks.append(DependencyGroup(group.label, f"{identity} · {group.caption}", group.rows, group.full))
    if not matched:
        blocks.append("В полученных результатах совпадений по этим признакам нет. Проверь покрытие в обоих отчётах.")
    return tuple(blocks)


def _dependency_group(items):
    first = items[0]
    severity = max((item.severity for item in items), key=SEVERITY.__getitem__)
    package = _show_path(first.package)
    version = _show_path(first.version)
    short_name = package if len(package) <= 23 else package[:22] + "…"
    short_version = version if len(version) <= 13 else version[:12] + "…"
    count = len(items)
    label = f"{package} {version} ({first.ecosystem})"
    facts = {fact for item in items for fact in item.context}
    fixed = sorted({version for item in items for version in item.fixed_versions})
    source = "Образ и lock-файл" if {"image", "lock"} <= facts else (
        "Образ" if "image" in facts else "Lock-файл" if "lock" in facts else ""
    )
    relationship = "прямая" if "direct" in facts else "транзитивная" if "transitive" in facts else ""
    if "dev" in facts and "runtime_candidate" not in facts:
        relationship = " · ".join(filter(None, (relationship, "dev в npm")))
    caption = f"{short_name} {short_version} · {count} · {_LEVEL[severity]}"
    compact_source = {"Образ и lock-файл": "Образ + lock", "Lock-файл": "Lock"}.get(source, source)
    for kind, observed in (("container", "Контейнер"), ("host", "Пакеты по SSH")):
        if kind in facts:
            compact_source = " + ".join(filter(None, (compact_source, observed)))
            source = " · ".join(filter(None, (source, observed)))
    fix_hint = ""
    if len(fixed) == 1:
        version_hint = fixed[0] if len(fixed[0]) <= 16 else fixed[0][:15] + "…"
        fix_hint = f"Испр. {version_hint}"
    elif fixed:
        fix_hint = "Версии с исправлениями ↓"
    compact_context = " · ".join(filter(None, (compact_source, relationship.split(" · ")[0], fix_hint)))
    if compact_context:
        caption += "\n   " + compact_context
    context = " · ".join(filter(None, (source, relationship)))
    if fixed:
        context = " · ".join(filter(None, (context, "Исправления по бюллетеням " + ", ".join(fixed[:3]))))
    if context:
        label += "\n" + context
    rows = tuple(f"{item.rule.removeprefix('OSV-').removeprefix('TRIVY-')} · {_LEVEL[item.severity]}\n"
                 + (_dependency_evidence(item).lstrip("\n")
                    or ", ".join(_show_path(path) for path in (item.locations or (item.path,))))
                 + ("\nИсточники · " + _sources(item) if item.sources else "")
                 + ("\nВерсии с исправлением · " + ", ".join(item.fixed_versions) if item.fixed_versions else "")
                 for item in items)
    full = tuple(_finding_text(item, ", ".join(_show_path(path) for path in (item.locations or (item.path,))), _DETAILS)
                 + ("\nВерсии с исправлением · " + ", ".join(item.fixed_versions) if item.fixed_versions else "")
                 for item in items)
    full = tuple(block + _dependency_evidence(item) for block, item in zip(full, items))
    if context:
        full = (label, *full)
    return DependencyGroup(label, caption, rows, full)


def _report(scan: Scan, *, fold_dependencies=False) -> tuple[str, str, str | tuple[str | DependencyGroup, ...]]:
    levels = Counter(finding.severity for finding in scan.findings)
    counts = [f"Файлов прочитано {scan.scanned}", f"Пропущено {scan.skipped}", f"Замечаний {len(scan.findings)}"]
    if levels:
        counts.extend(f"{_LEVEL[level]} {levels[level]}" for level in reversed(SEVERITY) if levels[level])
    details = []
    if scan.incomplete:
        gaps = []
        if not scan.scanned:
            gaps.append("Не нашлось доступных файлов для проверки. Выбери папку с исходниками или архивом образа.")
        for item in scan.input_gaps:
            if item.path == ".":
                continue
            line = f":{item.line}" if item.line > 1 else ""
            hint = _GAP_HELP.get(item.rule, "Проверь синтаксис файла и значения, которые задаются при запуске.")
            gaps.append(f"{_show_path(item.path)}{line}  ·  {hint}")
        if scan.errors:
            gaps.append(f"Ошибок чтения или превышений лимитов {scan.errors}. Проверь доступ и размер проекта.")
        if scan.unread_content and not scan.input_gaps:
            gaps.append(f"Не удалось обработать файлов {scan.unread_content}. Проверь кодировку и размер.")
        if scan.import_omitted:
            gaps.append(f"Пропущено записей из внешних отчётов {scan.import_omitted}. "
                        "Проверь формат и объём входных отчётов.")
        if gaps:
            details.append("\n".join(["Не удалось проверить", *gaps]))
    if fold_dependencies:
        missing = {name for name in ("osv", "trivy") if all(tool.name != name for tool in scan.tools)}
        rows = []
        if "osv" in missing:
            rows.append("CVE в зависимостях проекта · подготовь OSV-Scanner и его локальные базы.")
        if "trivy" in missing:
            rows.append("CVE в сохранённых образах · подготовь Trivy и базу, затем проверь папку с архивом образа.")
        if rows:
            details.append("Проверки CVE не запускались\n" + "\n".join(rows))
    if scan.tools and scan.incomplete:
        details.append(tool_summary(scan.tools, heading="Покрытие проверки"))
    dependency_items = {}
    if fold_dependencies:
        for item in scan.findings:
            if isinstance(item, DependencyFinding):
                key = (item.ecosystem, item.package, item.version)
                dependency_items.setdefault(key, []).append(item)
    for item in scan.findings:
        if fold_dependencies and isinstance(item, DependencyFinding):
            key = (item.ecosystem, item.package, item.version)
            group = dependency_items.pop(key, None)
            if group:
                details.append(_dependency_group(group))
            continue
        where = _show_path(item.path)
        if not isinstance(item, DependencyFinding) and not item.rule.startswith(("AGENT.", "CFG-GRAFANA-")) and item.rule not in _FILE_ONLY:
            where += f":{item.line}"
        details.append(_finding_text(item, where, _DETAILS))
    if not scan.findings and not scan.incomplete:
        details.append("Проверено\nВ доступных файлах не найдено совпадений с выбранными правилами.")
    if scan.tools and not scan.incomplete:
        details.append(tool_summary(scan.tools, heading="Покрытие проверки"))
    if scan.skipped:
        details.append("Пропущено при обходе\nСканер исключает двоичные файлы, ссылки и служебные папки, "
                       "включая .git, node_modules и каталоги сборки.")
    return _title(scan.incomplete, scan.findings), "   ·   ".join(counts), (
        tuple(details) if fold_dependencies else "\n\n".join(details))


def _server_label(target: ServerTarget):
    parts = []
    if target.include_web and target.web:
        parts.append(target.web)
    if target.include_ssh or target.include_docker or not target.web:
        port = f" · порт {target.ssh_port}" if target.ssh_port is not None else ""
        parts.append(("SSH " if target.include_ssh or target.include_docker else "") + target.ssh + port)
    return _show_path("   ·   ".join(parts))


def _site_issue(issue):
    return {
        "web_unavailable": "Укажи конечный HTTPS-адрес, который открывает публичную HTML-страницу с кодом 200.",
        "site_runtime_missing": "Не найден Node.js для проверки сайта. Используй установщик AI-Defender для своей системы "
                                "или проверь комплект tools/site.",
        "site_runtime_untrusted": "Файл Node.js не совпадает с проверенной версией 24.19.0. "
                                  "Проверь системную установку или комплект tools/site.",
        "site_runtime_platform": "Для проверки сайта нужна сборка Windows x64.",
    }.get(issue, _SERVER_ISSUES.get(issue, _SERVER_ISSUES["invalid_snapshot"]))


def _report_site(check) -> tuple[str, str, str]:
    if check.issue:
        return _title(True, ()), "Ответ сайта недоступен", _site_issue(check.issue)

    items = sorted(check.findings, key=lambda finding: -SEVERITY[finding.severity])
    title = _title(check.incomplete, items)
    details = [_finding_text(item, "HTTPS-ответ", _SERVER_DETAILS) for item in items]
    if not items and not check.incomplete:
        details.append("Проверено\nВ полученном ответе замечаний по текущим правилам нет.")
    if check.tools:
        details.append(tool_summary(check.tools))
    return title, f"HTTPS-ответов 1   ·   Замечаний {len(items)}", "\n\n".join(details)


def _report_server(report: ServerReport, target: ServerTarget | None = None, *, fold_dependencies=False) -> tuple[str, str, str | tuple[str | DependencyGroup, ...]]:
    sections = []
    unavailable = []
    completed = selected = findings = 0
    for name, label in _SECTIONS.items():
        check = getattr(report, name)
        if check is None:
            if not (target and target.site_tools):
                sections.append(f"{label}  ·  Пропущено по выбору")
            continue
        selected += 1
        items = [item for item in check.findings if item.rule not in _SERVER_GAPS]
        issue = check.issue or ("snapshot_incomplete" if len(items) != len(check.findings) else None)
        incomplete = bool(issue) or check.incomplete
        completed += not incomplete
        findings += len(items)
        heading = f"{label}  ·  {'Проверка неполная' if incomplete else 'Проверено'}"
        if check.containers is not None:
            heading += f"  ·  Контейнеров {check.containers}"
        rows = [heading]
        if incomplete:
            unavailable.append(label)
        if issue:
            rows.append(_site_issue(issue) if name == "web" else _SERVER_ISSUES.get(issue, _SERVER_ISSUES["invalid_snapshot"]))
        elif not items and not incomplete:
            rows.append("Нет запущенных контейнеров." if check.containers == 0 else "Замечаний по текущим правилам нет.")
        groups = {}
        for item in sorted(items, key=lambda finding: -SEVERITY[finding.severity]):
            if fold_dependencies and isinstance(item, DependencyFinding):
                groups.setdefault((item.ecosystem, item.package, item.version), []).append(item)
                continue
            if isinstance(item, DependencyFinding):
                where = ", ".join(_show_path(path) for path in (item.locations or (item.path,)))
            elif name == "docker":
                where = "Контейнер " + _show_path(item.path)
            elif name == "web":
                where = _show_path(target.web) if target and target.web else "Заголовки сайта"
            else:
                where = _show_path(target.ssh) if target else "Настройки SSH"
            rows.append("\n" + _finding_text(item, where, _SERVER_DETAILS))
        if check.tools:
            rows.append("\n" + tool_summary(check.tools))
        if (fold_dependencies and name in {"ssh", "docker"} and not issue and check.containers != 0
                and all(tool.name not in {"osv", "linux_inventory"} for tool in check.tools)):
            rows.append("\nПроверка CVE установленных пакетов не запускалась. "
                        "Подготовь OSV-Scanner и его локальные базы.")
        sections.append("\n".join(rows))
        sections.extend(_dependency_group(group) for group in groups.values())
    counts = f"Завершено {completed} из {selected}   ·   Замечаний {findings}"
    if not (target and target.site_tools):
        counts += f"   ·   Пропущено {3 - selected}"
    if unavailable:
        counts += "   ·   Не завершено — " + ", ".join(unavailable)
    return _title(completed < selected or not selected, findings), counts, (
        tuple(sections) if fold_dependencies else "\n\n".join(sections))
