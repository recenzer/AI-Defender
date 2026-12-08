"""Folder picker and localized report for the existing read-only scanner."""

from collections import Counter
from pathlib import Path
from queue import Empty, SimpleQueue
import sys
from threading import Thread
import tkinter as tk
from tkinter import filedialog, ttk

from . import __version__
from .model import SEVERITY
from .scan import Scan, scan_project


_LEVEL = {"critical": "Критично", "high": "Высокий риск", "medium": "Средний риск", "low": "Низкий риск"}
_DETAILS = {
    "secret.private-key": ("В файле есть данные в формате приватного ключа.", "Проверь, где используется ключ. Если он попал к посторонним, замени его."),
    "secret.github-token": ("В файле есть данные в формате токена GitHub.", "Если токен действующий, проверь, куда он мог попасть, и замени его при утечке."),
    "secret.slack-token": ("В файле есть данные в формате токена Slack.", "Если токен действующий, проверь, куда он мог попасть, и замени его при утечке."),
    "SRC.C.UNBOUNDED_READ": ("Вызов gets не ограничивает размер ввода.", "Используй чтение с ограничением размера и обрабатывай обрезанный ввод."),
    "SRC.PY.DYNAMIC_CODE": ("Python выполняет код из значения, которое сканер не распознал как постоянное.", "Замени eval или exec явной обработкой данных или разрешённых команд."),
    "SRC.PY.UNSAFE_DESERIALIZE": ("Этот способ десериализации опасен для входных данных из недоверенного источника.", "Используй формат данных и проверяй структуру после чтения."),
    "SRC.PY.UNSAFE_YAML": ("Загрузчик YAML допускает создание произвольных объектов.", "Используй safe_load и проверяй структуру данных."),
    "SRC.PY.SHELL": ("Команда запускается через командную оболочку.", "Передавай аргументы списком непосредственно выбранной программе."),
    "SRC.PY.INTERACTIVE_DEBUG": ("Включён интерактивный отладчик Python.", "Используй отладчик только в изолированной среде разработки."),
    "SRC.PY.TEMPFILE_RACE": ("Имя временного файла выбирается отдельно от его создания.", "Создавай временный файл атомарно через NamedTemporaryFile или mkstemp."),
    "SRC.PY.HTTP_INPUT_IN_SQL": ("Ввод из HTTP-запроса попадает в текст SQL.", "Передавай значения отдельными параметрами SQL-запроса."),
    "SRC.PY.ASGI_DEBUG": ("FastAPI или Starlette могут показывать детали ошибок посетителям.", "Отключи debug в средах, доступных внешним клиентам."),
    "SRC.DJANGO.DEBUG": ("В Django включены подробные страницы ошибок.", "Установи DEBUG=False в настройках развёртывания."),
    "SRC.DJANGO.WILDCARD_HOSTS": ("Django принимает любое имя хоста.", "Перечисли нужные хосты в ALLOWED_HOSTS или проверяй их доверенным middleware."),
    "SRC.DJANGO.LITERAL_SECRET_KEY": ("Ключ подписи Django записан в исходнике.", "Загружай SECRET_KEY из защищённого окружения или хранилища секретов."),
    "SRC.DJANGO.SESSION_COOKIE_INSECURE": ("Django разрешает передавать cookie сессии по HTTP.", "Включи HTTPS и установи SESSION_COOKIE_SECURE=True."),
    "SRC.DJANGO.CSRF_COOKIE_INSECURE": ("Django разрешает передавать CSRF-cookie по HTTP.", "Включи HTTPS и установи CSRF_COOKIE_SECURE=True."),
    "SRC.JS.SESSION_LITERAL_SECRET": ("Ключ подписи express-session записан в исходнике.", "Загружай ключ из защищённого окружения или хранилища секретов."),
    "SRC.JS.SESSION_COOKIE_INSECURE": ("Express-session разрешает передавать cookie сессии по HTTP.", "Включи HTTPS и cookie.secure, проверь настройки прокси."),
    "SRC.JS.SESSION_COOKIE_JS_READABLE": ("Express-session разрешает JavaScript читать cookie сессии.", "Включи cookie.httpOnly для идентификатора сессии."),
    "CFG-DOTENV-PRODUCTION-DEBUG": ("В production-конфиге включён APP_DEBUG.", "Установи APP_DEBUG=false и обнови кэш конфигурации перед выпуском."),
    "CFG-PHP-DISPLAY-ERRORS": ("В конфиге PHP включён вывод ошибок.", "Отключи display_errors для веб-запросов и храни подробности в защищённых логах."),
    "CFG-PHP-SESSION-COOKIE-JS-READABLE": ("Конфиг PHP позволяет JavaScript читать cookie сессии.", "Для встроенных сессий PHP включи session.cookie_httponly."),
    "SRC.TLS.VERIFICATION_DISABLED": ("Проверка TLS отключена или ослаблена.", "Включи проверку сертификата и имени сервера. При необходимости добавь доверенный CA."),
    "CFG-COMPOSE-PRIVILEGED": ("Контейнеру Compose запросили расширенные права.", "Убери privileged и оставь только нужные разрешения."),
    "CFG-COMPOSE-DOCKER-SOCKET": ("Сервису Compose открыт управляющий сокет Docker.", "Убери проброс сокета или вынеси нужную операцию в отдельный доверенный компонент."),
    "CFG-COMPOSE-HOST-NAMESPACE": ("Сервис Compose делит пространство имён с хостом.", "Оставь сетевую, процессную и IPC-изоляцию там, где она нужна."),
    "CFG-DOCKER-BUILD-UNSANDBOXED": ("Шаг сборки Docker отключает изоляцию.", "Используй стандартный режим сборки."),
    "CFG-DOCKER-EXPLICIT-ROOT": ("Финальный этап Docker указывает запуск от root.", "Назначь отдельного пользователя и нужные разрешения на файлы."),
    "CFG-KUBE-ESCALATION": ("Контейнер Kubernetes явно допускает повышение привилегий.", "Отключи allowPrivilegeEscalation, если приложению не требуется повышение прав."),
    "CFG-KUBE-HOST-NAMESPACE": ("Под делит пространство имён с узлом Kubernetes.", "Оставь изоляцию пространств имён там, где она нужна."),
    "CFG-KUBE-HOST-PATH": ("Под монтирует путь с узла Kubernetes.", "Используй отдельный том или проверь, какие файлы узла получает контейнер."),
    "CFG-KUBE-PRIVILEGED": ("Контейнер Kubernetes запрашивает привилегированный режим.", "Оставь только нужные разрешения контейнера."),
    "CFG-KUBE-SECCOMP-OFF": ("В конфиге Kubernetes отключён фильтр системных вызовов.", "Используй RuntimeDefault или подходящий профиль seccomp."),
    "CFG-GHA-MUTABLE-ACTION": ("GitHub Actions ссылается на изменяемую версию действия.", "Закрепи проверенное действие по полному SHA коммита."),
    "CFG-GHA-WRITE-ALL": ("Токену GitHub Actions выданы широкие права записи.", "Задай нужные разрешения для конкретных задач."),
    "CFG-SSH-EMPTY-PASSWORD": ("SSH допускает пустые пароли.", "Установи PermitEmptyPasswords no и используй вход по ключу, где возможно."),
    "CFG-SSH-ROOT-LOGIN": ("SSH разрешает прямой вход под root.", "Запрети прямой вход и используй отдельную учётную запись администратора."),
    "CFG-SSH-STRICT-MODES-OFF": ("SSH пропускает проверку владельца и прав доступа к файлам.", "Включи StrictModes и проверь владельцев и права доступа."),
    "AGENT.CLAUDE.BROAD_BASH": ("Claude Code заранее разрешены широкие команды Bash.", "Замени общее разрешение списком нужных команд."),
    "AGENT.CLAUDE.BROAD_POWERSHELL": ("Claude Code заранее разрешены широкие команды PowerShell.", "Замени общее разрешение списком нужных команд."),
    "AGENT.CLAUDE.STARTUP_COMMAND": ("Claude Code может запустить команду при старте сессии.", "Проверь команду и вызываемые скрипты перед запуском агента."),
    "AGENT.CODEX.UNSANDBOXED_NO_APPROVAL": ("В настройках Codex совмещены полный доступ и запуск без подтверждений.", "Используй ограниченные права и подтверждение действий за их пределами."),
    "AGENT.OPENCODE.BROAD_SHELL": ("OpenCode по умолчанию разрешены команды оболочки.", "Требуй подтверждение и добавь явные разрешения для нужных команд."),
    "AGENT.CONFIG.UNINSPECTED": ("Не получилось разобрать настройки агента.", "Проверь конфиг средствами самого агента и затем повтори проверку."),
}


def _show_path(path: str) -> str:
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in path)


def _report(scan: Scan) -> tuple[str, str, str]:
    levels = Counter(finding.severity for finding in scan.findings)
    gaps = scan.errors + scan.unread_content + scan.unsupported_policies
    title = "Проверка неполная" if gaps else ("Есть замечания" if scan.findings else "Замечаний по текущим правилам нет")
    counts = [f"Проверено файлов: {scan.scanned}", f"Пропущено объектов: {scan.skipped}", f"Замечаний: {len(scan.findings)}"]
    if levels:
        counts.extend(f"{_LEVEL[level]}: {levels[level]}" for level in reversed(SEVERITY) if levels[level])
    details = []
    if gaps:
        details.append(f"Не удалось прочитать или обойти: {scan.errors}. Неподдерживаемое содержимое: {scan.unread_content}. "
                       f"Неразобранные конфиги агента: {scan.unsupported_policies}.")
    for finding in scan.findings:
        message, remediation = _DETAILS.get(finding.rule, (finding.message, finding.remediation))
        details.append(f"{_LEVEL[finding.severity]} · {_show_path(finding.path)}:{finding.line}\n"
                       f"{message}\nЧто проверить: {remediation}\n{finding.rule}")
    if not details:
        details.append("Проверены доступные сканеру исходники и конфиги. Для другого проекта выбери новую папку.")
    return title, "  ·  ".join(counts), "\n\n".join(details)


class _Window:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.results = SimpleQueue()
        self.clipboard_text = ""
        root.title(f"AI-Defender {__version__}")
        root.geometry("810x610")
        root.minsize(480, 385)
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)

        body = ttk.Frame(root, padding=18)
        body.grid(sticky="nsew")
        body.columnconfigure(0, weight=1)
        body.rowconfigure(4, weight=1)
        header = ttk.Frame(body)
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text="Проверка проекта", font=("Segoe UI", 18, "bold")).grid(row=0, column=0, sticky="w")
        self.choose = ttk.Button(header, text="Выбрать папку…", command=self.pick_folder, padding=(12, 8))
        self.choose.grid(row=0, column=1, padx=(8, 0), sticky="e")
        self.choose.focus_set()

        self.path_label = ttk.Label(body, text="Выбери папку с исходным кодом.")
        self.path_label.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        self.status = ttk.Label(body, text="Готов к проверке", font=("Segoe UI", 12, "bold"))
        self.status.grid(row=2, column=0, sticky="ew", pady=(14, 4))
        self.summary = ttk.Label(body)
        self.summary.grid(row=3, column=0, sticky="ew")

        panel = ttk.Frame(body)
        panel.grid(row=4, column=0, sticky="nsew", pady=(10, 12))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.report = tk.Text(panel, wrap="word", padx=12, pady=10, font=("Segoe UI", 11),
                              background="SystemWindow", foreground="SystemWindowText", state="disabled")
        self.report.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(panel, orient="vertical", command=self.report.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.report.configure(yscrollcommand=scrollbar.set)

        self.copy = ttk.Button(body, text="Скопировать отчёт", command=self.copy_report, state="disabled", padding=(12, 8))
        self.copy.grid(row=5, column=0, sticky="e")
        self.progress = ttk.Progressbar(body, mode="indeterminate", length=130)
        self.progress.grid(row=5, column=0, sticky="w")
        self.progress.grid_remove()
        body.bind("<Configure>", self.wrap_labels)

    def wrap_labels(self, event):
        for label in (self.path_label, self.summary):
            label.configure(wraplength=max(200, event.width - 36))

    def pick_folder(self):
        directory = filedialog.askdirectory(parent=self.root, title="Папка проекта", mustexist=True)
        if directory:
            self.start(Path(directory))

    def start(self, path: Path):
        self.path_label.configure(text=_show_path(str(path)))
        self.status.configure(text="Проверяю файлы…")
        self.summary.configure(text="")
        self.set_details("")
        self.choose.state(["disabled"])
        self.copy.state(["disabled"])
        self.progress.grid()
        self.progress.start(14)
        Thread(target=self.scan, args=(path,), daemon=True).start()
        self.root.after(70, self.poll)

    def scan(self, path: Path):
        try:
            self.results.put(_report(scan_project(path)))
        except (OSError, ValueError, RecursionError):
            self.results.put(("Не удалось проверить папку", "", "Выбери доступную локальную папку без символических ссылок."))

    def poll(self):
        try:
            title, summary, details = self.results.get_nowait()
        except Empty:
            self.root.after(70, self.poll)
            return
        self.status.configure(text=title)
        self.summary.configure(text=summary)
        self.set_details(details)
        self.clipboard_text = "\n".join((title, self.path_label.cget("text"), summary, "", details))
        self.progress.stop()
        self.progress.grid_remove()
        self.choose.state(["!disabled"])
        self.copy.state(["!disabled"])

    def set_details(self, details: str):
        self.report.configure(state="normal")
        self.report.delete("1.0", "end")
        self.report.insert("1.0", details)
        self.report.configure(state="disabled")

    def copy_report(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.clipboard_text)
        self.copy.configure(text="Отчёт скопирован")
        self.root.after(1500, lambda: self.copy.configure(text="Скопировать отчёт"))


def main() -> None:
    root = tk.Tk()
    window = _Window(root)
    if len(sys.argv) > 1 and sys.argv[1]:
        root.after_idle(window.start, Path(sys.argv[1]))
    else:
        root.after(100, window.pick_folder)
    root.mainloop()


if __name__ == "__main__":
    main()
