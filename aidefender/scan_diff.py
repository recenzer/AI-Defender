"""Compare complete reports from the same project and analyzer settings."""

from collections import defaultdict

from .model import DependencyFinding, SEVERITY
from .reports import ReportGroup
from .secrets import redact_credentials


def _identity(item):
    if isinstance(item, DependencyFinding):
        advisory = item.rule.removeprefix("OSV-").removeprefix("TRIVY-")
        return (advisory, item.ecosystem, item.package, item.version)
    return (item.rule, item.path, item.message)


def _index(findings):
    indexed = defaultdict(list)
    for item in findings:
        indexed[_identity(item)].append(item)
    return indexed


def comparison(before, after):
    old, current = _index(before.findings), _index(after.findings)
    added, removed, retained = [], [], []
    def databases(scan):
        return {tool.name: tool.details for tool in scan.tools if tool.name in {"osv", "trivy"} and tool.details}
    previous_db, current_db = databases(before), databases(after)
    changed_db = any(previous_db[key] != current_db[key] for key in previous_db.keys() & current_db.keys())
    for key in sorted(old.keys() | current.keys()):
        previous, now = old.get(key, ()), current.get(key, ())
        matches = min(len(previous), len(now))
        retained.extend(now[:matches])
        added.extend(now[matches:])
        removed.extend(previous[matches:])

    rows = ["Сравнение с предыдущей полной проверкой",
            f"Появилось {len(added)}   ·   Осталось {len(retained)}"
            + (f"   ·   Ушло из отчёта {len(removed)}" if not after.incomplete and not changed_db else "")]
    if after.incomplete:
        rows.append("Текущая проверка неполная. Исчезнувшие замечания пока нельзя считать устранёнными.")
    elif changed_db:
        rows.append("Обновилась база CVE. По этой паре запусков устранение не подтверждается.")
    groups = [_group("Появилось", added), _group("Осталось", retained)]
    if not after.incomplete and not changed_db:
        groups.append(_group("Ушло из отчёта", removed))
    return ("\n".join(rows), *(group for group in groups if group is not None))


def _group(label, findings):
    if not findings:
        return None
    ordered = sorted(findings, key=lambda item: (-SEVERITY[item.severity], item.path, item.line, item.rule))
    rows = []
    for item in ordered:
        where = redact_credentials(item.path)
        where = "".join(char if char.isprintable() else repr(char)[1:-1] for char in where)
        rows.append(f"{item.rule}   ·   {where}")
    title = f"{label} · {len(findings)}"
    return ReportGroup(title, title, tuple(rows), (title + "\n" + "\n".join(rows),))
