"""Desktop update manager for native installers and portable archives."""
import os
import shutil
import subprocess
from pathlib import Path
from queue import Empty, SimpleQueue
import sys
from threading import Event, Thread
import tkinter as tk
from tkinter import ttk
import webbrowser

from . import __version__, updates
from .desktop_display import scaled_pixels


class UpdateManager:
    def __init__(self, root, header, scan_running):
        self.root = root
        self.scan_running = scan_running
        self.release = None
        self.timer = None
        self.cancel_install = None
        self.panel = None
        self.button = ttk.Button(header, style="Hint.TButton", text="Обновить", command=self.open)
        self.button.grid(row=0, column=4, sticky="e", padx=(8, 0))
        self.button.grid_remove()

    def close(self):
        if self.cancel_install is not None:
            self.cancel_install.set()
        if self.timer is not None:
            self.root.after_cancel(self.timer)
            self.timer = None

    def _dialog(self):
        if self.panel is None:
            self.panel = tk.Toplevel(self.root)
            self.panel.withdraw()
            self.panel.transient(self.root)
            self.panel.title("Обновления AI-Defender")
            width = min(scaled_pixels(self.root, 460), self.root.winfo_screenwidth())
            height = min(scaled_pixels(self.root, 340), self.root.winfo_screenheight())
            self.panel.geometry(f"{width}x{height}")
            self.panel.minsize(min(scaled_pixels(self.root, 360), width), min(scaled_pixels(self.root, 250), height))
            self.panel.protocol("WM_DELETE_WINDOW", self.panel.withdraw)
            body = ttk.Frame(self.panel, padding=16)
            body.pack(fill="both", expand=True)
            self.status = ttk.Label(body, wraplength=320)
            self.status.pack(fill="x", pady=(0, 10))
            self.status.bind("<Configure>", lambda event: self.status.configure(wraplength=event.width))
            self.progress = ttk.Progressbar(body, mode="determinate")
            self.options = ttk.Frame(body)
            self.mode = tk.StringVar(self.panel, "alongside")
            for label, value in (("Установить рядом", "alongside"), ("Заменить текущую сборку", "replace")):
                ttk.Radiobutton(self.options, text=label, variable=self.mode, value=value).pack(anchor="w", pady=2)

            self.notes_area = ttk.Frame(body)
            self.notes = tk.Text(self.notes_area, wrap="word", height=5, width=30, padx=8, pady=8,
                                 state="disabled", font=("Segoe UI", 10))
            scrollbar = ttk.Scrollbar(self.notes_area, orient="vertical", command=self.notes.yview)
            self.notes.configure(yscrollcommand=scrollbar.set)
            scrollbar.pack(side="right", fill="y")
            self.notes.pack(side="left", fill="both", expand=True)

            footer = ttk.Frame(body)
            footer.pack(side="bottom", fill="x", pady=(10, 0))
            self.close_button = ttk.Button(footer, text="Закрыть", command=self.panel.withdraw)
            self.close_button.pack(side="right")
            self.action = ttk.Button(footer, style="Accent.TButton")
            self.action.pack(side="right", padx=(0, 8))
        self.panel.deiconify()
        self.panel.lift()

    def _run(self, task, completed, *, on_poll=None, keep_running=False):
        result = SimpleQueue()

        def run():
            try:
                result.put((task(), None))
            except Exception as error:
                reason = error.args[0] if isinstance(error, updates.UpdateError) and error.args else "failed"
                result.put((None, reason))

        def poll():
            if on_poll is not None:
                on_poll()
            try:
                value, error = result.get_nowait()
            except Empty:
                self.timer = self.root.after(70, poll)
                return
            self.timer = None
            completed(value, error)

        Thread(target=run, daemon=on_poll is None and not keep_running).start()
        self.timer = self.root.after(70, poll)

    def check(self, *, automatic=False):
        if self.timer is not None:
            return

        def done(release, error):
            self.release = release
            if release:
                self.button.grid()
            else:
                self.button.grid_remove()
            if self.panel is not None:
                if release:
                    self._offer()
                else:
                    self.status.configure(text="Не удалось проверить обновления." if error
                                          else f"У тебя последняя версия {__version__}.")
                    self.action.configure(text="Проверить ещё раз", command=self.check, state="normal")

        if not automatic:
            self.status.configure(text="Проверяю обновления…")
            self.action.configure(state="disabled")
        self._run(updates.latest_release, done)

    def open(self):
        self._dialog()
        if self.timer is not None:
            if not self.status.cget("text"):
                self.status.configure(text="Проверяю обновления…")
                self.action.configure(state="disabled")
            return
        if not self.status.cget("text"):
            if self.release:
                self._offer()
            else:
                self.check()

    def _offer(self):
        release = self.release
        self.status.configure(text=f"Доступна версия {release.version}")
        if getattr(sys, "frozen", False) and release.filename:
            if not release.native_installer:
                self.options.pack(anchor="w")
            self.action.configure(text="Установить", command=self._install, state="normal")
        else:
            self.action.configure(text="Открыть релиз", command=lambda: webbrowser.open(release.page), state="normal")

    def _install(self):
        release = self.release
        current = Path(sys.executable)
        if release.native_installer and self.scan_running():
            self.status.configure(text="Дождись завершения проверки и нажми «Установить».")
            return
        replace = not release.native_installer and self.mode.get() == "replace"
        self.cancel_install = cancel = Event()
        progress = SimpleQueue()
        self.progress.configure(mode="determinate", value=0, maximum=release.size)
        self.progress.pack(fill="x", pady=(0, 10))
        self.close_button.configure(text="Отмена", command=self._cancel_install)
        self.panel.protocol("WM_DELETE_WINDOW", self._cancel_install)

        def refresh():
            latest = None
            while True:
                try:
                    latest = progress.get_nowait()
                except Empty:
                    break
            if latest is not None and not cancel.is_set():
                self._show_progress(*latest)

        def done(launcher, error):
            self.cancel_install = None
            self.progress.stop()
            self.progress.pack_forget()
            self.close_button.configure(text="Закрыть", command=self.panel.withdraw, state="normal")
            self.panel.protocol("WM_DELETE_WINDOW", self.panel.withdraw)
            if error is not None:
                message = {
                    "cancelled": "Обновление отменено. Текущая сборка готова к работе.",
                    "exists": f"Версия уже распакована в updates/{release.version}/AI-Defender.",
                    "integrity": "Контрольная сумма не совпала. Попробуй скачать ещё раз.",
                }.get(error, "Не удалось обновить. Проверь сеть и доступ к папке программы.")
                self.status.configure(text=message)
                if not release.native_installer:
                    self.options.pack(anchor="w")
                self.action.configure(text="Установить", command=self._install, state="normal")
            elif release.native_installer:
                self._open_native_installer(launcher, cancel.is_set())
            elif replace:
                self.status.configure(text="Обновление готово. Закрой другие окна AI-Defender перед заменой.")
                self.action.configure(text="Заменить и перезапустить", state="normal",
                                      command=lambda: self._replace(launcher, current))
            else:
                self.show_notes(release.version, release.notes, launcher)

        self.options.pack_forget()
        self.status.configure(text="Подключаюсь к GitHub…")
        self.action.configure(state="disabled")
        self._run(lambda: updates.install_release(
            release, current, replace=replace, progress=lambda *state: progress.put(state), cancelled=cancel.is_set,
        ), done, on_poll=refresh)

    def _open_native_installer(self, launcher, cancelled):
        if cancelled:
            message = "Обновление отменено. Текущая сборка готова к работе."
        elif self.scan_running():
            message = "Дождись завершения проверки и нажми «Установить»."
        else:
            release = self.release
            self.status.configure(text="Запускаю новую версию…")
            self.close_button.configure(state="disabled")
            self.panel.protocol("WM_DELETE_WINDOW", self.panel.bell)
            self.panel.grab_set()

            def activate():
                try:
                    updates.launch_native(release, launcher)
                except (OSError, updates.UpdateError, subprocess.SubprocessError):
                    shutil.rmtree(launcher.parent, ignore_errors=True)
                    raise

            def activated(_, error):
                if error is None:
                    self.root.destroy()
                    return
                self.panel.grab_release()
                self.close_button.configure(state="normal")
                self.panel.protocol("WM_DELETE_WINDOW", self.panel.withdraw)
                message = {
                    "startup": "Новая версия не открылась. Можно продолжить в текущей версии.",
                    "busy": "Обновление уже выполняется в другом окне или из той же папки.",
                }.get(error, "Не удалось открыть обновление. Проверь доступ к папке программы и попробуй ещё раз.")
                if error.startswith("recovery:"):
                    message = "Не удалось вернуть предыдущий AppImage. Папка восстановления:\n" + error[9:]
                self.status.configure(text=message)
                self.action.configure(text="Установить", command=self._install, state="normal")

            self._run(activate, activated, keep_running=True)
            return
        shutil.rmtree(launcher.parent, ignore_errors=True)
        self.status.configure(text=message)
        self.action.configure(text="Установить", command=self._install, state="normal")

    def _show_progress(self, phase, received, total):
        if phase == "download":
            percent = min(100, received * 100 // total)
            self.status.configure(text=f"Скачиваю обновление · {percent}%\n"
                                       f"{received / 1024**2:.1f} из {total / 1024**2:.1f} МиБ")
            self.progress.configure(value=received)
        elif phase == "verify":
            self.status.configure(text="Сверяю контрольную сумму…")
        else:
            self.status.configure(text="Распаковываю обновление…")
            self.progress.configure(mode="indeterminate", maximum=100, value=0)
            self.progress.start(18)

    def _cancel_install(self):
        if self.cancel_install is not None:
            self.cancel_install.set()
            self.status.configure(text="Отменяю обновление…")
            self.close_button.configure(state="disabled")
            self.progress.stop()

    def _replace(self, launcher, current):
        if self.scan_running():
            self.status.configure(text="Дождись завершения проверки, затем нажми «Заменить и перезапустить».")
            return
        try:
            updates.launch_update(launcher, "--finish-update", str(os.getpid()), str(current),
                                  updates.launcher_digest(current), self.release.notes)
        except (OSError, ValueError):
            self.status.configure(text="Не удалось запустить замену. Попробуй ещё раз.")
        else:
            self.root.destroy()

    def show_notes(self, version, notes, launcher=None):
        self._dialog()
        self.options.pack_forget()
        self.status.configure(text=f"Версия {version} установлена\n\nЧто нового")
        self.notes_area.pack(fill="both", expand=True)
        self.notes.configure(state="normal")
        self.notes.delete("1.0", "end")
        self.notes.insert("1.0", notes.strip() or "Автор релиза не добавил описание.")
        self.notes.configure(state="disabled")
        if launcher is None:
            self.action.pack_forget()
        else:
            self.action.configure(text="Запустить новую версию", state="normal", command=lambda: self._launch(launcher))

    def _launch(self, launcher):
        try:
            updates.launch_update(launcher)
        except OSError:
            self.status.configure(text="Не удалось запустить новую версию.")
        else:
            self.action.configure(text="Версия запущена", state="disabled")
