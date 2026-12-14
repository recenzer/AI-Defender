"""Audit local GitHub Actions inputs using an isolated, offline zizmor process."""

from pathlib import Path, PurePosixPath
import re
from dataclasses import replace
from tempfile import TemporaryDirectory
from time import monotonic

from .model import Finding, SEVERITY
from .tool_files import ToolError, verified_tool
from .tool_rules import ToolRun
from .tool_runner import run_json


AUDIT_GUIDE = {
    "unpinned-uses": ("В GitHub Actions используется изменяемая ссылка на действие.",
                      "Закрепи действие по полному SHA коммита, а образ по дайджесту."),
    "excessive-permissions": ("Токену GitHub Actions выданы слишком широкие права.",
                              "Укажи минимальные разрешения отдельно для тех задач, которым они нужны."),
    "artipacked": ("После checkout учётные данные могут остаться доступны следующим шагам.",
                   "Если шагам не нужен токен Git, задай persist-credentials: false."),
    "template-injection": ("Данные из контекста GitHub подставляются прямо в команду.",
                           "Передавай значение через переменную окружения и обрабатывай его как данные."),
    "dangerous-triggers": ("Запуск из запроса на изменения требует проверки прав и доверия к коду.",
                           "Раздели проверку входящих изменений и задачи с привилегиями."),
    "cache-poisoning": ("Общий кэш может влиять на сборку с более высокими правами.",
                        "Раздели кэши по уровню доверия и проверь, кто может их записывать."),
    "self-hosted-runner": ("Задача выполняется на собственном раннере.",
                           "Выдели отдельные короткоживущие раннеры для задач с недоверенным кодом."),
}
_LEVELS = {"Unknown": "low", "Informational": "low", "Low": "low", "Medium": "medium",
           "High": "high", "Critical": "critical"}
_OVERLAPS = {"unpinned-uses": "CFG-GHA-MUTABLE-ACTION", "excessive-permissions": "CFG-GHA-WRITE-ALL"}


def workflow_file(relative):
    path = PurePosixPath(relative)
    return ((path.parent.parts == (".github", "workflows") and path.suffix in {".yml", ".yaml"})
            or path.name in {"action.yml", "action.yaml"})


def _parsed(records, files, native):
    findings = set()
    for item in records:
        try:
            code = item["ident"]
            if not isinstance(code, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", code):
                raise ValueError
            severity = _LEVELS[item["determinations"]["severity"]]
            primary = [loc for loc in item["locations"] if loc["symbolic"]["kind"] == "Primary"]
            if not primary:
                raise ValueError
            for loc in primary:
                path = Path(loc["symbolic"]["key"]["Local"]["verbatim_path"]).as_posix()
                if path not in files:
                    raise ValueError
                source = loc["concrete"]["location"]
                start, end = (source[key]["row"] for key in ("start_point", "end_point"))
                if type(start) is not int or type(end) is not int or not 0 <= start <= end <= files[path]:
                    raise ValueError
                matches = [item for item in native.get((_OVERLAPS.get(code), path), ())
                           if start + 1 <= item.line <= end + 1]
                if len(matches) == 1:
                    base, = matches
                    findings.add(replace(base, sources=("builtin", "zizmor"),
                                         severity=max(base.severity, severity, key=SEVERITY.__getitem__)))
                    continue
                message, fix = AUDIT_GUIDE.get(code, (
                    f"Локальный аудит zizmor отметил правило {code}.",
                    f"Проверь отмеченный YAML и описание правила {code} в документации zizmor.",
                ))
                findings.add(Finding(f"ZIZMOR-{code}", severity, path, start + 1, message, fix, sources=("zizmor",)))
        except (AttributeError, KeyError, OSError, TypeError, ValueError):
            raise ToolError("bad_output") from None
    return findings


class WorkflowAudit:
    def __init__(self):
        self.items = {}
        self.size = 0
        self.omitted = False

    def add(self, relative, data):
        if len(self.items) >= 128 or self.size + len(data) > 8 * 1024 * 1024:
            self.omitted = True
        else:
            self.items[relative] = data
            self.size += len(data)

    def analyze(self, base, progress):
        if not self.items:
            status = "incomplete" if self.omitted else "skipped"
            return ToolRun("zizmor", status, 0, reason="input_limit" if self.omitted else "no_workflows"), []
        native = {}
        for item in base:
            if item.rule in _OVERLAPS.values():
                native.setdefault((item.rule, item.path), set()).add(item)
        if progress is not None:
            progress("zizmor", len(self.items))
        findings = set()
        done = 0
        reason = "input_limit" if self.omitted else ""
        try:
            exe = verified_tool("zizmor")
            with TemporaryDirectory(prefix="ad-workflow-") as scratch:
                root = Path(scratch)
                files = {}
                for relative, data in self.items.items():
                    path = root / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
                    files[relative] = data.count(b"\n")
                flags = [exe, "--offline", "--no-config", "--no-ignores", "--strict-collection",
                         "--no-exit-codes", "--format", "json", "--"]
                pending = [list(files)]
                deadline = monotonic() + 40
                while pending:
                    group = pending.pop()
                    timeout = min(15, deadline - monotonic())
                    if timeout <= 0:
                        reason = "timeout"
                        break
                    try:
                        output = run_json([*flags, *group], root, timeout=timeout)
                        findings.update(_parsed(output, files, native))
                        done += len(group)
                    except ToolError as error:
                        if str(error) in {"failed", "output_limit"} and len(group) > 1:
                            split = len(group) // 2
                            pending.extend((group[split:], group[:split]))
                        else:
                            reason = "syntax" if str(error) == "failed" else str(error)
        except ToolError as error:
            reason = str(error)
        except (OSError, ValueError):
            reason = "failed"
        rows = {}
        for item in findings:
            key = item.rule, item.path, item.line, item.sources
            previous = rows.get(key)
            if previous is None or SEVERITY[item.severity] > SEVERITY[previous.severity]:
                rows[key] = item
        return ToolRun("zizmor", "incomplete" if reason else "completed", done, len(rows), reason), list(rows.values())
