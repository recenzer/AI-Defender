"""Desktop interface for read-only project and server checks."""

from dataclasses import replace
import os
from pathlib import Path
from queue import Empty, SimpleQueue
import sys
from tempfile import NamedTemporaryFile
from threading import Event, Thread
from time import monotonic
import tkinter as tk
from tkinter import filedialog, font, messagebox, ttk

from . import __version__, analyzer_setup, updates
from .app_icon import shield_png
from .cli_path import offer_unix_cli
from .desktop_display import configure_windows_dpi, scaled_pixels
from .osv_scanner import prepared as osv_prepared
from .guidance_ru import _LEVEL, _SERVER_ISSUES
from .nuclei_report import read_report
from .reports import (ReportGroup, _report_site, _SECTIONS, _report, _report_server, _server_label, _show_path,
                      compare_cve_evidence)
from .scan import scan_project
from .scan_control import checkpoint, scan_cancellation, ScanCancelled
from .scan_diff import comparison
from .server_check import check_site, ServerTarget, check_server, selected_target, validate_identity_file
from .tool_files import local_analyzers_prepared, tools_dir
from .tool_reports import TOOL_NAMES, _report_nuclei
from .update_dialog import UpdateManager


_SSH_HELP = (
    "Укажи имя пользователя и адрес сервера.\n\n"
    "Порт 22    deploy@server.example.com\n"
    "Другой порт    deploy@server.example.com:2222\n\n"
    "Подойдёт имя хоста из настроек OpenSSH. Сначала проверь вход по ключу "
    "командой ssh в терминале этой же системы. Если ключ хранится в файле, "
    "укажи его кнопкой «С ключом…»."
)
_DOCKER_HELP = (
    "Проверяются до 24 работающих контейнеров на Linux. "
    "Docker использует вход через SSH, даже если проверка настроек SSH отключена. "
    "Если Docker не установлен, сними этот флажок."
)
_EXTENDED_HELP = (
    "В проекте Ruff проверит Python, Hadolint проверит Dockerfile.\n\n"
    "На сервере добавятся лимиты SSH, состояние контейнеров, журналы и память. "
    "Дополнительных запросов к сайту нет."
    + (" Приложение предложит скачать анализаторы и базы, которые понадобятся для выбранной проверки."
       if analyzer_setup.supported() else "")
)
_INTRO = {
    "site": (
        "Проверка сайта", "Введи адрес и нажми Enter.",
        "В одном отчёте будут настройки HTTPS, заголовки и политика безопасности страницы.",
    ),
    "project": (
        "Что проверит AI-Defender", "Код проекта не запускается. Данные остаются на компьютере.",
        "Код и настройки\nПроверим исходники, настройки веб-приложений, Docker и сборки.\n\n"
        "Секреты и доступы\nПоищем случайно сохранённые ключи и слишком широкие права ИИ-агентов.\n\n"
        "Результат\nДля каждого замечания покажем место, причину и способ исправления.",
    ),
}
_BG, _INK, _MUTED, _BORDER, _ACCENT = "#F2F5FA", "#192940", "#495E75", "#CED8E6", "#1954C4"
_SURFACE = "#FFFFFF"
_FONT = ("Segoe UI", 10)
_BOLD = ("Segoe UI", 10, "bold")
_MAX_BLOCKS = 180
_CANCELLED = ("Проверка отменена", "Можно повторить проверку.", "")


def _styles(root):
    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")
    style.configure(".", font=_FONT, background=_BG, foreground=_INK)
    style.configure("TLabel", background=_BG, foreground=_INK)
    style.configure("Brand.TLabel", font=("Segoe UI", 16, "bold"))
    style.configure("Subtle.TLabel", foreground=_MUTED)
    style.configure("Title.TLabel", font=("Segoe UI", 14, "bold"))
    style.configure("TNotebook", background=_BG, bordercolor=_BORDER, lightcolor=_BORDER,
                    darkcolor=_BORDER, borderwidth=0, tabmargins=0)
    style.configure("TNotebook.Tab", padding=(18, 8), font=_BOLD, borderwidth=0)
    style.map("TNotebook.Tab", padding=[("selected", (18, 8)), ("!selected", (18, 8))],
              expand=[("selected", (0, 0, 0, 0))], bordercolor=[("selected", _BORDER), ("!selected", _BG)],
              lightcolor=[("selected", _SURFACE), ("!selected", _BG)],
              background=[("selected", _SURFACE), ("active", "#E0EAFD")],
              foreground=[("disabled", "#7A899B"), ("selected", _ACCENT)])
    style.configure("Panel.TFrame", background=_SURFACE)
    for name in ("Panel.TLabel", "Panel.TCheckbutton"):
        style.configure(name, background=_SURFACE, foreground=_INK)
    style.map("Panel.TCheckbutton", background=[("active", _SURFACE)])
    # Keep the native keyboard behavior with high-contrast, DPI-aware indicators.
    size = max(16, round(root.winfo_fpixels("12p")))
    icons = []
    for edge, fill, selected in ((_MUTED, _SURFACE, False), (_ACCENT, _ACCENT, True),
                                 (_BORDER, _BG, False), (_BORDER, _BORDER, True)):
        icon = tk.PhotoImage(master=root, width=size + 5, height=size)
        icon.put(edge, to=(0, 0, size, size))
        icon.put(fill, to=(1, 1, size - 1, size - 1))
        if selected:
            for x in range(3, size - 2):
                y = round(size * 0.67 - abs(x - size * 0.40))
                icon.put("white", to=(x, max(1, y - 1), x + 1, y + 2))
        icons.append(icon)
    style.indicators = icons
    style.element_create("Panel.Checkbutton.indicator", "image", icons[0],
                         ("disabled", "selected", icons[3]), ("disabled", icons[2]), ("selected", icons[1]))
    style.layout("Panel.TCheckbutton", [
        ("Checkbutton.padding", {"sticky": "nswe", "children": [
            ("Panel.Checkbutton.indicator", {"side": "left", "sticky": ""}),
            ("Checkbutton.focus", {"side": "left", "sticky": "w", "children": [
                ("Checkbutton.label", {"sticky": "nswe"}),
            ]}),
        ]}),
    ])
    style.configure("Top.TCheckbutton", background=_BG, foreground=_INK)
    style.layout("Top.TCheckbutton", style.layout("Panel.TCheckbutton"))
    style.map("Top.TCheckbutton", background=[("active", _BG)])
    style.configure("Caption.TLabel", background=_SURFACE, foreground=_MUTED)
    style.configure("Error.TLabel", background=_SURFACE, foreground="#A0232D")
    style.configure("TEntry", padding=(8, 6), fieldbackground=_SURFACE, bordercolor=_BORDER,
                    lightcolor=_BORDER, darkcolor=_BORDER)
    style.map("TEntry", bordercolor=[("focus", _ACCENT)], fieldbackground=[("disabled", "#EDF2F7")])
    style.configure("TButton", font=_BOLD, padding=(12, 7), background=_SURFACE, bordercolor=_BORDER,
                    lightcolor=_SURFACE, darkcolor=_SURFACE, foreground=_INK)
    style.map("TButton", background=[("disabled", "#EDF2F7"), ("active", "#E6EFFF")],
              foreground=[("disabled", "#6F8096")])
    style.configure("Accent.TButton", background=_ACCENT, foreground="white", lightcolor=_ACCENT,
                    darkcolor=_ACCENT, bordercolor=_ACCENT)
    style.map("Accent.TButton", background=[("disabled", "#D9E3F3"), ("pressed", "#113883"), ("active", "#12459E")],
              foreground=[("disabled", "#556A85")], bordercolor=[("disabled", _BORDER)])
    style.configure("Dependency.TButton", padding=(8, 4), anchor="w", foreground=_ACCENT)
    style.configure("Hint.TButton", padding=(5, 2), foreground=_ACCENT, font=_FONT)
    style.configure("Horizontal.TProgressbar", background=_ACCENT, troughcolor="#DCE5F2", thickness=5,
                    borderwidth=0, lightcolor=_ACCENT, darkcolor=_ACCENT)
    return style


class _Tooltip:
    def __init__(self, anchor, text, *hover_widgets):
        self.anchor = anchor
        self.text = text
        self.timer = None
        self.popup = None
        for widget in (anchor, *hover_widgets):
            widget.bind("<Enter>", self.schedule, add=True)
            widget.bind("<Leave>", self.hide, add=True)
        for event in ("<Escape>", "<FocusOut>", "<Unmap>"):
            anchor.bind(event, self.hide, add=True)

    def schedule(self, _event=None):
        if self.timer is None and self.popup is None:
            self.timer = self.anchor.after(400, self.show)

    def show(self):
        if self.timer is not None:
            self.anchor.after_cancel(self.timer)
            self.timer = None
        if self.popup is not None or not self.anchor.winfo_viewable():
            return
        popup = tk.Toplevel(self.anchor)
        self.popup = popup
        popup.withdraw()
        popup.overrideredirect(True)
        outline = ttk.Frame(popup, borderwidth=1, relief="solid", padding=12)
        outline.pack(fill="both", expand=True)
        ttk.Label(outline, text=self.text, justify="left", wraplength=320).pack(anchor="w")
        popup.update_idletasks()
        x = self.anchor.winfo_rootx() + self.anchor.winfo_width() - popup.winfo_reqwidth()
        y = self.anchor.winfo_rooty() + self.anchor.winfo_height() + 4
        if y + popup.winfo_reqheight() > self.anchor.winfo_screenheight():
            y = self.anchor.winfo_rooty() - popup.winfo_reqheight() - 4
        x = min(x, self.anchor.winfo_screenwidth() - popup.winfo_reqwidth() - 8)
        popup.geometry(f"+{max(0, x)}+{max(0, y)}")
        popup.deiconify()

    def hide(self, _event=None):
        if self.timer is not None:
            self.anchor.after_cancel(self.timer)
            self.timer = None
        if self.popup is not None:
            self.popup.destroy()
            self.popup = None


class _Window:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.check_server_cve = osv_prepared()
        self.results = SimpleQueue()
        self.history = {}
        self.cve_evidence = {}
        self.cve_comparison = ()
        self.clipboard_text = ""
        self.last_folder = None
        self.project_baseline = None
        self.project_cancel = None
        self.running = False
        self.current = "project"
        self.copy_timer = self.poll_timer = self.fit_timer = None
        root.bind("<Destroy>", self._cancel_timers, add=True)
        self.style = _styles(root)
        packaged = bool(getattr(sys, "frozen", False) and tools_dir().is_dir())
        self.extended = tk.BooleanVar(root, packaged)
        self.using_extra = False
        root.title(f"AI-Defender {__version__}")
        self.icon = tk.PhotoImage(master=root, data=shield_png(scaled_pixels(root, 32)))
        root.iconphoto(True, self.icon)
        width = min(scaled_pixels(root, 920), root.winfo_screenwidth() - scaled_pixels(root, 40))
        height = min(scaled_pixels(root, 740), root.winfo_screenheight() - scaled_pixels(root, 90))
        root.geometry(f"{width}x{height}")
        root.minsize(min(scaled_pixels(root, 580), width), min(scaled_pixels(root, 510), height))
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)
        body = self.body = ttk.Frame(root, padding=(20, 12, 20, 16))
        body.grid(sticky="nsew")
        body.columnconfigure(0, weight=1)
        body.rowconfigure(6, weight=1)

        header = ttk.Frame(body)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        header.columnconfigure(2, weight=1)
        ttk.Label(header, image=self.icon).grid(row=0, column=0, padx=(0, 9))
        ttk.Label(header, text="AI-Defender", style="Brand.TLabel").grid(row=0, column=1, sticky="w")
        build_label = __version__
        ttk.Label(header, text=build_label, style="Subtle.TLabel").grid(row=0, column=2, sticky="w", padx=10)
        self.extra_option = ttk.Checkbutton(header, text="Расширенные проверки", style="Top.TCheckbutton",
                                            variable=self.extended, command=self._mode_changed)
        self.extra_option.grid(row=0, column=3, sticky="e")
        self.refresh_databases = tk.BooleanVar(root)
        self.refresh_option = ttk.Checkbutton(header, text="Обновить базы при следующей проверке",
                                              style="Top.TCheckbutton", variable=self.refresh_databases)
        self.refresh_option.grid(row=1, column=2, columnspan=3, sticky="e")
        self.refresh_option.grid_remove()
        self.extra_tooltip = _Tooltip(self.extra_option, _EXTENDED_HELP)
        self.extra_option.bind("<F1>", lambda _: self.extra_tooltip.show())
        self.updater = UpdateManager(root, header, lambda: self.running)

        self.tabs = ttk.Notebook(body)
        self.tabs.grid(row=1, column=0, sticky="ew")
        self.tabs.enable_traversal()
        self.project = ttk.Frame(self.tabs, padding=14, style="Panel.TFrame")
        self.site = ttk.Frame(self.tabs, padding=14, style="Panel.TFrame")
        self.pages = {"project": self.project, "site": self.site}
        self.tabs.add(self.site, text="Сайт и сервер", underline=0)
        self.tabs.add(self.project, text="Проект", underline=0)
        self._site_form()
        self._project_form()
        self.tabs.select(self.project)
        self.tabs.bind("<<NotebookTabChanged>>", self._change_page)

        self.path_font = font.Font(root=root, font=_FONT)
        self.full_label = ""
        self.path_label = ttk.Label(body, style="Subtle.TLabel", width=1, font=self.path_font)
        self.path_label.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        title_line = ttk.Frame(body)
        title_line.grid(row=3, column=0, sticky="ew", pady=(10, 2))
        title_line.columnconfigure(0, weight=1)
        self.status = ttk.Label(title_line, style="Title.TLabel", width=1)
        self.status.grid(row=0, column=0, sticky="ew")
        self.copy = ttk.Button(title_line, text="Скопировать отчёт", command=self.copy_report, state="disabled")
        self.copy.grid(row=0, column=1, sticky="e", padx=(8, 0))
        self.save = ttk.Button(title_line, text="Сохранить…", command=self.save_report, state="disabled")
        self.save.grid(row=0, column=2, sticky="e", padx=(8, 0))
        self.correlate = ttk.Button(title_line, text="Сверить CVE…", command=self.compare_reports)
        self.correlate.grid(row=0, column=3, sticky="e", padx=(8, 0))
        self.correlate.grid_remove()
        self.summary = ttk.Label(body, style="Subtle.TLabel", width=1)
        self.summary.grid(row=4, column=0, sticky="ew", pady=(2, 2))
        self.progress_row = ttk.Frame(body)
        self.progress_row.grid(row=5, column=0, sticky="ew", pady=(6, 0))
        self.progress_row.columnconfigure(0, weight=1)
        self.progress_row.grid_remove()
        self.progress = ttk.Progressbar(self.progress_row, mode="indeterminate")
        self.progress.grid(row=0, column=0, sticky="ew")
        self.cancel_scan = ttk.Button(self.progress_row, text="Отменить", style="Hint.TButton",
                                      command=self._cancel_project_scan)
        self.cancel_scan.grid(row=0, column=1, padx=(8, 0))
        self.cancel_scan.grid_remove()

        panel = ttk.Frame(body, style="Panel.TFrame")
        panel.grid(row=6, column=0, sticky="nsew", pady=(10, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.report = tk.Text(panel, width=1, height=3, wrap="word", padx=16, pady=10, font=("Segoe UI", 11),
                              foreground=_INK, background=_SURFACE, selectbackground=_ACCENT, selectforeground="white",
                              state="disabled", relief="flat", borderwidth=0, highlightthickness=1,
                              highlightbackground=_BORDER, highlightcolor=_ACCENT, takefocus=True, spacing3=3)
        self.report.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(panel, orient="vertical", command=self.report.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.report.configure(yscrollcommand=scrollbar.set)
        self._report_styles()
        self.report.bind("<Tab>", lambda event: self._focus_neighbor(event, False))
        self.report.bind("<Shift-Tab>", lambda event: self._focus_neighbor(event, True))
        root.bind("<Control-o>", self._choose_shortcut)
        root.bind("<F5>", self._repeat)
        root.bind("<Escape>", lambda _: self._hide_tips())
        body.bind("<Configure>", self.wrap_labels)
        self._change_page()


    def _site_form(self):
        self.site.columnconfigure(0, weight=1)
        self.site_label = ttk.Label(self.site, text="Домен или HTTPS-адрес", style="Panel.TLabel")
        self.site_label.grid(row=0, column=0, sticky="w")
        self.site_value = tk.StringVar(self.root)
        self.site_address = ttk.Entry(self.site, textvariable=self.site_value)
        self.site_address.grid(row=1, column=0, sticky="ew", pady=(5, 0))
        self.site_address.bind("<Return>", self.start_site)
        self.site_button = ttk.Button(self.site, text="Проверить сайт", style="Accent.TButton", command=self.start_site)
        self.site_button.grid(row=1, column=1, sticky="e", padx=(8, 0), pady=(5, 0))
        self.include_remote = tk.BooleanVar(self.root)
        self.remote_option = ttk.Checkbutton(self.site, text="Добавить SSH и Docker", variable=self.include_remote,
                                             style="Panel.TCheckbutton", command=self._remote_changed)
        self.remote_option.grid(row=2, column=0, columnspan=2, sticky="w", pady=(9, 0))
        self.server = ttk.Frame(self.site, style="Panel.TFrame")
        self.server.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        self._server_form()
        self.server.grid_remove()
        self.site_value.trace_add("write", self._site_edited)

    def _site_edited(self, *_):
        if not self.running and self.current == "site":
            self.history.pop("site", None)
            self.cve_comparison = ()
            self._display("", *_INTRO["site"], ready=False)
            self._settings_changed()

    def _remote_changed(self):
        if self.include_remote.get():
            self.server.grid()
        else:
            self.server.grid_remove()
        self._site_edited()
        self._change_page()

    def start_site(self, _event=None):
        if self.running or self.current != "site":
            return "break"
        if self.include_remote.get():
            self.start_server()
            return "break"
        try:
            target = selected_target(self.site_value.get(), "", web=True, ssh=False, docker=False)
        except ValueError:
            self._display("", "Проверь адрес", "Введи домен или конечный HTTPS-адрес. Например, example.org.",
                          "", ready=False)
            self.site_address.focus_set()
        else:
            self.start_check(_server_label(target), "Проверяю сайт…", self.scan_site, target.web,
                             summary="Получаю страницу и проверяю заголовки…")
        return "break"

    def scan_site(self, url):
        self.results.put(("done", _report_site(check_site(url))))

    def _project_form(self):
        form = self.project
        form.columnconfigure(0, weight=1)
        self.project_hint = ttk.Label(form, text="Папка с исходниками или файлами сборки",
                                      style="Panel.TLabel", width=1)
        self.project_hint.grid(row=0, column=0, sticky="ew")
        self.again = ttk.Button(form, text="Перепроверить", command=self._repeat)
        self.again.grid(row=0, column=1, sticky="e", padx=(8, 0))
        self.again.grid_remove()
        self.choose = ttk.Button(form, text="Выбрать папку…", command=self.pick_folder, style="Accent.TButton")
        self.choose.grid(row=0, column=2, sticky="e", padx=(8, 0))

    def _mode_changed(self):
        if self.running:
            return
        self.history.pop("project", None)
        self.cve_comparison = ()
        if self.include_remote.get():
            self.history.pop("site", None)
        self._change_page()

    def _show_site(self):
        if self.current != "site":
            self.tabs.select(self.site)
            self._change_page()

    def open_report(self, path: Path):
        if self.running:
            return
        self._show_site()
        self.start_check("Сохранённый отчёт Nuclei", "Разбираю отчёт…", self.scan_report, path,
                         summary="Группирую записи на компьютере…")

    def start_input(self, path: Path):
        """Explorer can pass a project folder or a saved report to the executable."""
        if path.suffix.lower() in {".txt", ".log", ".jsonl"}:
            if str(path).startswith(("\\\\", "//")) or not path.is_dir():
                self.open_report(path)
                return
        if self.current != "project":
            self.tabs.select(self.project)
            self._change_page()
        self.start(path)

    def scan_report(self, path: Path):
        try:
            result = _report_nuclei(read_report(path))
        except Exception:
            result = ("Разбор неполный", "Не удалось прочитать отчёт",
                      "Проверь, что файл до 8 МиБ сохранён в UTF-8 или UTF-16 с меткой кодировки.")
        self.results.put(("done", result))

    def _server_form(self):
        self.server.columnconfigure(0, weight=1)
        options = ttk.Frame(self.server, style="Panel.TFrame")
        options.grid(row=0, column=0, columnspan=2, sticky="ew")
        self.include_ssh = tk.BooleanVar(self.root, True)
        self.include_docker = tk.BooleanVar(self.root, True)
        self.options = []
        for label, variable in (("SSH", self.include_ssh), ("Docker", self.include_docker)):
            check = ttk.Checkbutton(options, text=label, variable=variable, style="Panel.TCheckbutton",
                                    command=self._site_edited)
            check.pack(side="left", padx=(0, 16))
            self.options.append(check)
        self.ssh_option, self.docker_option = self.options
        self.docker_tooltip = _Tooltip(self.docker_option, _DOCKER_HELP)

        caption = ttk.Frame(self.server, style="Panel.TFrame")
        caption.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(4, 3))
        title = ttk.Label(caption, text="Подключение по SSH", style="Panel.TLabel")
        title.pack(side="left")
        help_button = ttk.Button(caption, text="Формат", style="Hint.TButton", width=8)
        help_button.pack(side="left", padx=6)
        self.ssh_tooltip = _Tooltip(help_button, _SSH_HELP, title)
        help_button.configure(command=self.ssh_tooltip.show)

        self.ssh_value = tk.StringVar(self.root)
        self.ssh_target = ttk.Entry(self.server, textvariable=self.ssh_value)
        self.ssh_target.grid(row=2, column=0, sticky="ew")
        self.ssh_target.bind("<F1>", lambda _: self.ssh_tooltip.show())
        self.ssh_target.bind("<Return>", self.start_site)
        self.docker_option.bind("<F1>", lambda _: self.docker_tooltip.show())
        self.ssh_value.trace_add("write", self._site_edited)

        self.choose_key = ttk.Button(self.server, text="С ключом…", command=self.pick_ssh_key)
        self.choose_key.grid(row=2, column=1, sticky="e", padx=(8, 0))
        self.form_notice = ttk.Label(self.server, text="", style="Caption.TLabel", width=1)
        self.form_notice.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(5, 0))
        self.form_notice.grid_remove()

    def _report_styles(self):
        for name, color in {"high": "#B42330", "critical": "#911434", "medium": "#945000", "low": "#235693",
                            "section": _INK, "good": "#136548", "warn": "#914915", "muted": _MUTED}.items():
            self.report.tag_configure(name, font=("Segoe UI", 11, "bold"), foreground=color, spacing1=5, spacing3=5)
        self.report.tag_configure("fix_label", font=("Segoe UI", 11, "bold"), foreground="#155E51", spacing1=3)
        self.report.tag_configure("fix", foreground="#155E51", spacing1=3)
        self.report.tag_configure("rule", font=("Consolas", 10), foreground=_MUTED, spacing1=2, spacing3=4)

    @staticmethod
    def _focus_neighbor(event, backwards):
        widget = event.widget.tk_focusPrev() if backwards else event.widget.tk_focusNext()
        widget.focus_set()
        return "break"

    def wrap_labels(self, event):
        width = event.width - 44
        self._show_target(width)
        self.summary.configure(wraplength=max(200, width))
        self.status.configure(wraplength=max(210, width - 210))
        self.form_notice.configure(wraplength=max(240, width - 32))
        self.project_hint.configure(wraplength=max(140, width - 360))
        self._fit_form()

    def _show_target(self, width):
        label = self.full_label
        if label and self.path_font.measure(label) > width:
            half = min(len(label) // 2, max(5, width // 16))
            while half > 4 and self.path_font.measure(label[:half] + "…" + label[-half:]) > width:
                half -= 1
            label = label[:half] + "…" + label[-half:]
        self.path_label.configure(text=label)

    def _cancel_timers(self, event):
        if event.widget is self.root:
            self.updater.close()
            if self.project_cancel is not None:
                self.project_cancel.set()
            for timer in (self.copy_timer, self.poll_timer, self.fit_timer):
                if timer is not None:
                    self.root.after_cancel(timer)

    def _schedule_fit(self):
        if self.fit_timer is None:
            self.fit_timer = self.root.after_idle(self._fit_form)

    def _fit_form(self):
        self.fit_timer = None
        form = self.pages[self.current]
        self.tabs.configure(height=form.winfo_reqheight())

    def _change_page(self, _event=None):
        self.current = next((name for name, form in self.pages.items() if self.tabs.select() == str(form)), "project")
        if self.current == "project" or self.include_remote.get():
            self.extra_option.grid()
        else:
            self.extra_option.grid_remove()
        if (self.current == "project" or self.include_remote.get()) and self.extended.get() and analyzer_setup.enabled():
            self.refresh_option.grid()
        else:
            self.refresh_option.grid_remove()
        self._hide_tips()
        self._schedule_fit()
        if self.running:
            return
        if self.current in self.history:
            self._display_history()
        else:
            self._display("", *_INTRO[self.current], ready=False)
        (self.site_address if self.current == "site" else self.choose).focus_set()

    def _hide_tips(self):
        for tip in (self.ssh_tooltip, self.docker_tooltip, self.extra_tooltip):
            tip.hide()

    def _choose_shortcut(self, _event=None):
        if not self.running:
            self.tabs.select(self.project)
            self._change_page()
            self.pick_folder()
        return "break"

    def _repeat(self, _event=None):
        if not self.running:
            if self.current == "site":
                self.start_site()
            elif self.last_folder is None:
                self.pick_folder()
            else:
                self.start(self.last_folder)
        return "break"

    def _notice(self, text, *, error=False):
        self.form_notice.configure(text=text, style="Error.TLabel" if error else "Caption.TLabel")
        if text:
            self.form_notice.grid()
        else:
            self.form_notice.grid_remove()
        self._schedule_fit()

    def _settings_changed(self):
        remote = self.include_remote.get() and (self.include_ssh.get() or self.include_docker.get())
        for control in (self.ssh_target, self.choose_key):
            control.state(["!disabled" if remote and not self.running else "disabled"])
        self.site_button.configure(text="Проверить" if self.include_remote.get() else "Проверить сайт")
        self.site_label.configure(text="Домен или HTTPS-адрес (можно оставить пустым)" if self.include_remote.get()
                                  else "Домен или HTTPS-адрес")
        self._notice("")

    def pick_folder(self):
        if self.running:
            return
        directory = filedialog.askdirectory(parent=self.root, title="Папка проекта", mustexist=True)
        if directory:
            self.start(Path(directory))

    def start(self, path: Path):
        if self.running:
            return
        self.last_folder = path
        self.again.grid()
        self.project_hint.configure(text="Перепроверка сравнивает отчёты.")
        self._schedule_fit()
        self.start_check(_show_path(str(path)), "Проверяю файлы…", self.scan, path,
                         cancellable=True, prepare_tools=True)

    def read_server_target(self):
        if self.running:
            return None
        address = self.site_value.get().strip()
        ssh = self.include_ssh.get()
        docker = self.include_docker.get()
        if (ssh or docker) and not self.ssh_value.get().strip():
            self._notice("Укажи пользователя и адрес сервера, например deploy@server.example.com.", error=True)
            self.ssh_target.focus_set()
            return None
        try:
            target = selected_target(address, self.ssh_value.get(), web=bool(address), ssh=ssh, docker=docker)
            if address and target.web is None:
                raise ValueError("web_domain")
        except ValueError as error:
            reason = str(error)
            widget, hint = {
                "selection": (self.site_address, "Введи адрес сайта или выбери проверку SSH либо Docker."),
                "ssh": (self.ssh_target, "Проверь пользователя, адрес и порт. Например, deploy@server.example.com:2222."),
                "web_domain": (self.site_address, "Укажи домен HTTPS-страницы. Для SSH по IP очисти поле сайта."),
            }.get(reason, (self.site_address, "Укажи домен или HTTPS-адрес без логина, порта и параметров."))
            self._notice(hint, error=True)
            widget.focus_set()
            return None
        self._settings_changed()
        return replace(target, extended=self.extended.get(), site_tools=True, check_cve=self.check_server_cve)

    def start_server(self):
        target = self.read_server_target()
        if target is not None:
            if target.include_web and not (target.include_ssh or target.include_docker):
                self.start_check(_server_label(target), "Проверяю сайт…", self.scan_site, target.web,
                                 summary="Получаю страницу и проверяю заголовки…")
            else:
                self.run_server(target)

    def pick_ssh_key(self):
        target = self.read_server_target()
        if target is None or not (target.include_ssh or target.include_docker):
            return
        self._hide_tips()
        selected = filedialog.askopenfilename(parent=self.root, title="Приватный SSH-ключ", filetypes=(("Все файлы", "*"),))
        if not selected:
            return
        identity = Path(selected)
        try:
            validate_identity_file(identity)
        except (OSError, ValueError):
            self._notice(_SERVER_ISSUES["ssh_identity"], error=True)
            self.choose_key.focus_set()
            return
        self.run_server(replace(target, identity_file=identity))

    def run_server(self, target: ServerTarget):
        count = sum((target.include_web, target.include_ssh, target.include_docker))
        self.start_check(_server_label(target), "Идёт проверка…", self.scan_server, target, total=count,
                         prepare_tools=target.include_ssh or target.include_docker)

    def _controls(self, busy):
        for control in (self.site_address, self.site_button, self.choose, self.again, self.remote_option, self.ssh_target,
                        self.choose_key, self.extra_option, self.refresh_option, *self.options):
            control.state(["disabled" if busy else "!disabled"])
        for name, form in self.pages.items():
            if name != self.current:
                self.tabs.tab(form, state="disabled" if busy else "normal")
        if not busy:
            self._settings_changed()

    def _cancel_project_scan(self):
        if self.project_cancel is not None:
            self.project_cancel.set()
            self.summary.configure(text="Останавливаю проверку…")
            self.cancel_scan.state(["disabled"])

    def start_check(self, label, title, worker, target, total=0, *, summary=None, cancellable=False,
                    prepare_tools=False):
        if self.running:
            return
        self.using_extra = self.extended.get()
        self._hide_tips()
        prepare = prepare_tools and self.using_extra and analyzer_setup.enabled()
        refresh = prepare and self.refresh_databases.get()
        self.analyzer_notice = ""
        self.cve_comparison = ()
        if refresh:
            self.refresh_databases.set(False)
        self.running = True
        self.project_cancel = Event() if cancellable or prepare else None
        self._controls(True)
        self.active_label = label
        self.partial = {}
        self.total = total
        if summary is None:
            summary = f"Получено ответов 0 из {total}" if total else "Читаю доступные файлы…"
        self._display(label, title, summary, "", ready=False)
        self.progress_row.grid()
        if cancellable or prepare:
            self.cancel_scan.state(["!disabled"])
            self.cancel_scan.grid()
        if total and not prepare:
            self.progress.configure(mode="determinate", value=0, maximum=total)
        else:
            self.progress.configure(mode="indeterminate", value=0, maximum=100)
            self.progress.start(18)
        if prepare:
            self.status.configure(text="Подготовка анализаторов…")
            self.summary.configure(text="Определяю нужные инструменты и проверяю локальные базы…")
            task = lambda: self._plan_analyzers(title, worker, target, refresh)
        else:
            task = lambda: worker(target)
        Thread(target=task, daemon=self.project_cancel is None).start()
        self.poll_timer = self.root.after(40, self.poll)

    def _plan_analyzers(self, title, worker, target, refresh):
        try:
            with scan_cancellation(self.project_cancel):
                selection = (analyzer_setup.server_selection() if isinstance(target, ServerTarget)
                             else analyzer_setup.project_selection(target))
                setup = analyzer_setup.plan(selection, refresh=refresh)
                checkpoint()
        except ScanCancelled:
            self.results.put(("done", _CANCELLED))
        except Exception:
            self.results.put(("analyzer_plan", (title, worker, target, None)))
        else:
            self.results.put(("analyzer_plan", (title, worker, target, setup)))

    def _confirm_analyzers(self, setup):
        items = [TOOL_NAMES.get(key, key) for key in setup.tools]
        if setup.ecosystems:
            items.append("базы OSV (" + ", ".join(setup.ecosystems) + ")")
        if setup.trivy_database:
            items.append("база образов Trivy")
        message = "Скачать или восстановить компоненты для этой проверки?\n\n" + ", ".join(items) + "."
        mib = 1024 ** 2
        if setup.download_bytes:
            message += f"\nЗагрузка программ ≈ {setup.download_bytes / mib:.0f} МиБ."
        if setup.installed_bytes:
            message += f" На диске после установки ≥ {setup.installed_bytes / mib:.0f} МиБ для программ."
        if setup.ecosystems or setup.trivy_database:
            message += "\nБазы загружаются отдельно. Размер зависит от версии базы."
            if setup.database_bytes:
                message += f" Предыдущие копии этих баз занимали {setup.database_bytes / mib:.0f} МиБ."
        message += "\n\nМожно продолжить проверку с уже доступными средствами."
        return messagebox.askyesno("Расширенные проверки", message, parent=self.root, default=messagebox.YES)

    def _prepare_then_check(self, title, worker, target, setup):
        try:
            with scan_cancellation(self.project_cancel):
                if setup is not None:
                    analyzer_setup.install(setup, lambda name: self.results.put(("prepare", name)))
                checkpoint()
        except ScanCancelled:
            self.results.put(("done", _CANCELLED))
            return
        except analyzer_setup.ToolError as error:
            reason = error.args[0] if error.args else None
            self.results.put(("analyzer_warning", reason))
        except Exception:
            self.results.put(("analyzer_warning", None))
        self.results.put(("prepared", (title, worker, target)))

    def scan(self, path: Path):
        last = 0.0

        def progress(scanned, findings):
            nonlocal last
            now = monotonic()
            if now - last >= 0.1:
                last = now
                self.results.put(("files", (scanned, findings)))

        def tool_progress(name, count):
            self.results.put(("tool", (name, count)))

        try:
            options = {"extended": True, "tool_progress": tool_progress} if self.using_extra else {}
            managed_extended = self.using_extra and analyzer_setup.supported()
            if osv_prepared() or managed_extended:
                options.update(osv=True, tool_progress=tool_progress)
            if local_analyzers_prepared() or managed_extended:
                options.update(local_analyzers=True, tool_progress=tool_progress)
            with scan_cancellation(self.project_cancel):
                scan = scan_project(path, progress=progress, **options)
                checkpoint()
            result = _report(scan, fold_dependencies=True)
            key = path.resolve(), tuple(sorted(name for name in options if name != "tool_progress"))
            previous = self.project_baseline
            if previous is not None and previous[0] == key:
                delta = comparison(previous[1], scan)
                result = (*result[:2], (*delta, *result[2]))
            evidence = tuple(item for item in scan.findings if getattr(item, "evidence_locations", ()))
            baseline = None if scan.incomplete else (key, scan)
            result = (*result, evidence, baseline)
        except ScanCancelled:
            result = _CANCELLED
        except Exception:
            # Do not echo paths, credentials or tracebacks from untrusted inputs.
            result = ("Проверка неполная", "Не удалось проверить папку",
                      "Убедись, что папка доступна и открыта напрямую, без символических ссылок. Затем повтори проверку.")
        self.results.put(("done", result))

    def scan_server(self, target: ServerTarget):
        def progress(name, check):
            self.results.put(("section", (name, check)))

        try:
            if target.extended and osv_prepared():
                target = replace(target, check_cve=True)
            checks = check_server(target, progress=progress)
            result = _report_server(checks, target, fold_dependencies=True)
            evidence = tuple(item for item in checks.docker.findings if getattr(item, "evidence_locations", ())) \
                if checks.docker is not None else ()
            result = (*result, evidence)
        except Exception:
            result = ("Проверка неполная", "Не удалось получить результаты",
                      "Проверь выбранные параметры и доступность нужных инструментов. Повтори проверку.")
        self.results.put(("done", result))

    def poll(self):
        self.poll_timer = None
        while True:
            try:
                kind, data = self.results.get_nowait()
            except Empty:
                self.poll_timer = self.root.after(50, self.poll)
                return
            if kind == "analyzer_plan":
                title, worker, target, setup = data
                if self.project_cancel.is_set():
                    self.results.put(("done", _CANCELLED))
                    continue
                if setup is None:
                    self.analyzer_notice = "Не удалось проверить локальные анализаторы перед сканированием."
                consent = setup is not None and setup.actionable and self._confirm_analyzers(setup)
                if self.project_cancel.is_set():
                    self.results.put(("done", _CANCELLED))
                    continue
                Thread(target=self._prepare_then_check,
                       args=(title, worker, target, setup if consent else None)).start()
                continue
            cancelled = self.project_cancel is not None and self.project_cancel.is_set()
            if cancelled:
                if kind not in {"done", "prepared"}:
                    continue
                kind, data = "done", _CANCELLED
            if kind == "analyzer_warning":
                self.analyzer_notice = "Не удалось подготовить анализаторы. Проверка выполнена доступными средствами."
                if data == "setup_rollback_failed":
                    self.analyzer_notice += " Предыдущие файлы сохранены в папке .recovery-* рядом с каталогом анализаторов."
            elif kind == "prepare":
                self.summary.configure(text=f"Загружаю и проверяю {TOOL_NAMES.get(data, data)}…")
            elif kind == "prepared":
                title, worker, target = data
                self.status.configure(text=title)
                if self.total:
                    self.progress.stop()
                    self.progress.configure(mode="determinate", value=0, maximum=self.total)
                    self.cancel_scan.grid_remove()
                    self.summary.configure(text=f"Получено ответов 0 из {self.total}")
                else:
                    self.summary.configure(text="Читаю доступные файлы…")
                Thread(target=worker, args=(target,)).start()
            elif kind == "files":
                self.summary.configure(text=f"Прочитано файлов {data[0]}   ·   Замечаний {data[1]}")
            elif kind == "tool":
                unit = {"osv": "Версий пакетов", "trivy": "Архивов образов"}.get(data[0], "Файлов")
                self.summary.configure(text=f"{TOOL_NAMES[data[0]]}   ·   {unit} {data[1]}")
            elif kind == "section":
                name, check = data
                self.partial[name] = "Проверка неполная" if check.incomplete else "Проверено"
                self.progress.configure(value=len(self.partial))
                self.summary.configure(text=f"Получено ответов {len(self.partial)} из {self.total}")
                self.set_details("\n\n".join(f"{_SECTIONS[key]}  ·  {value}" for key, value in self.partial.items()))
            else:
                self.progress.stop()
                self.progress_row.grid_remove()
                self.cancel_scan.grid_remove()
                self.project_cancel = None
                self.running = False
                self._controls(False)
                self.cve_evidence[self.current] = data[3] if len(data) > 3 else ()
                if len(data) > 4 and data[4] is not None:
                    self.project_baseline = data[4]
                if self.analyzer_notice and data != _CANCELLED:
                    title, summary, details = data[:3]
                    if isinstance(details, str):
                        details = tuple(details.split("\n\n")) if details else ()
                    data = title, summary, (self.analyzer_notice, *details)
                self.history[self.current] = self.active_label, *data[:3]
                self._display_history()
                return

    def _display_history(self):
        label, title, summary, details = self.history[self.current]
        if self.current == "site" and self.cve_comparison:
            details = (details,) if isinstance(details, str) else details
            details = (*self.cve_comparison, *details)
        self._display(label, title, summary, details)

    def _display(self, label, title, summary, details, *, ready=True):
        self.full_label = label
        self._show_target(max(200, self.body.winfo_width() - 44))
        if label:
            self.path_label.grid()
        else:
            self.path_label.grid_remove()
        color = {"Разбор неполный": "#914915", "Есть что проверить": "#1954C4",
                 "Проверка неполная": "#914915", "Есть замечания": "#A82230",
                 "Замечаний по текущим правилам нет": "#136548"}.get(title, _INK)
        self.status.configure(text=title, foreground=color)
        self.summary.configure(text=summary, wraplength=max(200, self.body.winfo_width() - 12))
        if ready:
            full = details if isinstance(details, str) else "\n\n".join(
                "\n\n".join(block.full) if isinstance(block, ReportGroup) else block for block in details)
            self.clipboard_text = "\n".join((title, label, summary, "", full))
        else:
            self.clipboard_text = ""
        if self.copy_timer is not None:
            self.root.after_cancel(self.copy_timer)
            self.copy_timer = None
        self.copy.configure(text="Скопировать отчёт")
        for button in (self.copy, self.save):
            if ready:
                button.state(["!disabled"])
                button.grid()
            else:
                button.state(["disabled"])
                button.grid_remove()
        if (ready and self.current == "site" and "project" in self.history
                and self.cve_evidence.get("project") and self.cve_evidence.get("site")):
            self.correlate.grid()
        else:
            self.correlate.grid_remove()
        self.set_details(details)

    def set_details(self, details: str | tuple[str | ReportGroup, ...]):
        self.report.configure(state="normal")
        self.report.delete("1.0", "end")
        blocks = details.split("\n\n", _MAX_BLOCKS) if isinstance(details, str) else details
        if len(blocks) > _MAX_BLOCKS:
            blocks = ["Показана часть отчёта. Скопируй или сохрани полный отчёт.", *blocks[:_MAX_BLOCKS]]
        for number, block in enumerate(blocks):
            if number:
                self.report.insert("end", "\n" if isinstance(block, ReportGroup) else "\n\n")
            if isinstance(block, ReportGroup):
                self._insert_group(block, number)
                continue
            if block.count("\n") > 200:
                block = "\n".join(block.split("\n", 200)[:200]) + "\nПолный список доступен при копировании и сохранении."
            for index, line in enumerate(block.splitlines()):
                if index:
                    self.report.insert("end", "\n")
                tag = ""
                if index == 0:
                    tag = next((key for key, level in _LEVEL.items() if line.startswith(level + "  ·  ")), "section")
                    if "  ·  Проверено" in line or line == "Проверено":
                        tag = "good"
                    elif "  ·  Проверка неполная" in line or line == "Не удалось проверить":
                        tag = "warn"
                    elif "  ·  Пропущено" in line or line == "Пропущено при обходе":
                        tag = "muted"
                elif line.startswith("Как исправить   "):
                    self.report.insert("end", "Как исправить   ", "fix_label")
                    line = line.removeprefix("Как исправить   ")
                    tag = "fix"
                elif line.startswith(("SRC.", "CFG-", "AGENT.", "secret.", "SSH-", "CONTAINER-", "HTTP-",
                                      "RUFF-", "HADOLINT-", "CSP-EVALUATOR-", "EXT-", "MDN-", "SITE-", "OSV-",
                                      "ZIZMOR-", "TRIVY-", "ARTIFACT-")):
                    tag = "rule"
                self.report.insert("end", line, tag)
        self.report.configure(state="disabled")
        self.report.yview_moveto(0)

    def _insert_group(self, group: ReportGroup, index: int):
        tag = f"dependency_details_{index}"
        button = ttk.Button(self.report, style="Dependency.TButton", text="▸ " + group.caption, takefocus=True)

        def toggle():
            self.report.configure(state="normal")
            try:
                ranges = self.report.tag_ranges(tag)
                if ranges:
                    self.report.delete(ranges[0], ranges[-1])
                    button.configure(text="▸ " + group.caption)
                else:
                    rows = list(group.rows[:200])
                    if len(group.rows) > len(rows):
                        rows.append("Полный список доступен при копировании и сохранении.")
                    point = self.report.index(f"{button} +1c")
                    self.report.insert(point, "\n" + "\n".join((group.label, *rows)), (tag,))
                    button.configure(text="▾ " + group.caption)
            finally:
                self.report.configure(state="disabled")

        button.configure(command=toggle)
        self.report.window_create("end", window=button, align="center")

    def compare_reports(self):
        if self.running or self.current != "site" or not {"project", "site"} <= self.history.keys():
            return
        project = self.cve_evidence.get("project")
        docker = self.cve_evidence.get("site")
        if not project or not docker:
            return
        project_label = self.history["project"][0]
        server = self.history["site"][0]
        if not messagebox.askyesno(
            "Сопоставление CVE",
            f"Сопоставить результаты проекта и сервера, которые относятся к одной системе?\n\n"
            f"Проект · {project_label}\nСервер · {server}",
            parent=self.root, default=messagebox.NO,
        ):
            return
        scope = f"Источники сравнения\nПроект · {project_label}\nСервер · {server}"
        self.cve_comparison = (scope, *compare_cve_evidence(project, docker))
        self._display_history()

    def save_report(self):
        if self.running or not self.clipboard_text:
            return
        report_text = self.clipboard_text
        destination = filedialog.asksaveasfilename(
            parent=self.root, title="Сохранить отчёт", initialfile="AI-Defender-report.txt",
            defaultextension=".txt", filetypes=(("Текст UTF-8", "*.txt"),),
        )
        if not destination:
            return
        temporary = None
        try:
            path = Path(destination)
            with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as report:
                temporary = Path(report.name)
                report.write(report_text)
            temporary.replace(path)
        except OSError:
            messagebox.showerror("Не удалось сохранить отчёт", "Проверь доступ к папке и выбери файл снова.",
                                 parent=self.root)
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass

    def copy_report(self):
        if self.running or not self.clipboard_text:
            return
        if self.copy_timer is not None:
            self.root.after_cancel(self.copy_timer)
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.clipboard_text)
            self.copy.configure(text="Скопировано")
        except tk.TclError:
            self.copy.configure(text="Буфер занят")

        def restore():
            self.copy_timer = None
            self.copy.configure(text="Скопировать отчёт")

        self.copy_timer = self.root.after(1500, restore)


def main() -> None:
    configure_windows_dpi()
    args = sys.argv[1:]
    frozen = getattr(sys, "frozen", False)
    executable = Path(sys.executable)
    if frozen and len(args) == 5 and args[0] == "--finish-update":
        try:
            updates.finish_replacement(executable, Path(args[2]), int(args[1]), args[3], args[4])
        except Exception as error:
            root = tk.Tk()
            root.withdraw()
            text = "Не удалось заменить сборку. Проверь доступ к папке программы и закрой другие окна AI-Defender."
            if isinstance(error, updates.UpdateError) and str(error).startswith("recovery:"):
                text = "Не удалось вернуть часть файлов. Резервная копия находится по пути:\n" + str(error)[9:]
            if isinstance(error, updates.UpdateError) and str(error) in {"busy", "changed"}:
                text = "Сборка уже обновляется или изменилась. Открой приложение и снова проверь обновления."
            messagebox.showerror("Обновление AI-Defender", text, parent=root)
            root.destroy()
        return

    root = tk.Tk()
    window = _Window(root)
    if frozen and sys.platform == "linux" and os.environ.get(updates._APPIMAGE_READY):
        def report_ready(event):
            if event.widget is root and root.winfo_viewable():
                root.unbind("<Visibility>", notification)
                updates.report_appimage_ready()

        notification = root.bind("<Visibility>", report_ready, add="+")
    if frozen and len(args) == 4 and args[0] == "--update-complete":
        def cleanup():
            try:
                updates.clean_replacement(executable, Path(args[2]), int(args[1]))
            except (OSError, ValueError, updates.UpdateError):
                pass

        Thread(target=cleanup).start()
        root.after_idle(window.updater.show_notes, __version__, args[3])
    else:
        if args in (["--setup-cli"], ["--remove-cli-path"]):
            root.after_idle(lambda: offer_unix_cli(root, force=True, remove=args[0] == "--remove-cli-path"))
        elif args:
            root.after_idle(window.start_input, Path(args[0]))
        elif sys.platform in {"linux", "darwin"}:
            root.after_idle(offer_unix_cli, root)
        if os.environ.get("AIDEFENDER_NO_UPDATE_CHECK") != "1":
            root.after_idle(lambda: window.updater.check(automatic=True))
    root.mainloop()


if __name__ == "__main__":
    main()
