"""Exercise the real Tk widgets with local files and synthetic collector output."""

import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import threading
from time import monotonic, sleep
import unittest
from unittest.mock import ANY, patch

from aidefender import reports, server_check
from aidefender.guidance_ru import _DETAILS, _SERVER_DETAILS
from aidefender.model import Finding
from aidefender.rules import RULES
from aidefender.scan import Scan
from aidefender.server_check import Check, ServerReport, check_server, selected_target


class DesktopReports(unittest.TestCase):
    def test_every_visible_rule_has_a_russian_explanation_and_fix(self):
        for mapping, scope in ((_DETAILS, RULES["project"].values()),
                               (_SERVER_DETAILS, (RULES["infrastructure"][area] for area in ("http", "ssh", "docker")))):
            self.assertEqual(set(mapping), {rule for group in scope for rule in group})
            for rule, parts in mapping.items():
                with self.subTest(rule=rule):
                    self.assertEqual(len(parts), 2)
                    for part in parts:
                        self.assertRegex(part, "[А-Яа-я]")

    def test_incomplete_checks_and_masking(self):
        marker = "dckr_" + "pat_" + "Ab9" * 10
        high = Finding("CFG-PACKAGE-TLS-VERIFY-OFF", "high", marker + "/.npmrc", 4, "fallback", "fallback")
        gap = Finding("SCAN.INPUT.ENCODING", "medium", marker + "/secret.js", 1, "gap", "gap")
        title, summary, details = reports._report(Scan(scanned=1, skipped=2, unread_content=1,
                                                       findings=[high], input_gaps=[gap]))
        self.assertIn("неполная", title)
        self.assertIn("Замечаний 1", summary)
        self.assertIn("Пропущено 2", summary)
        self.assertIn(".npmrc:4", details)
        self.assertIn("UTF-8", details)
        self.assertIn("Как исправить", details)
        for text in (details, reports._show_path(marker + "\npath")):
            self.assertNotIn(marker, text)
            self.assertIn("[redacted-secret]", text)
        self.assertNotIn("fallback", details)
        self.assertNotIn("\n", reports._show_path(marker + "\npath"))

    def test_coverage_warning_is_not_an_additional_docker_finding(self):
        items = (Finding("CONTAINER-SNAPSHOT-INCOMPLETE", "medium", "test", 1, "gap", "gap"),
                 Finding("CONTAINER-PRIVILEGED", "high", "app-1", 1, "x", "x"))
        title, summary, text = reports._report_server(ServerReport(None, Check(), Check(items, containers=1)))
        self.assertEqual(title, "Проверка неполная")
        self.assertIn("Завершено 1 из 2", summary)
        self.assertIn("Замечаний 1", summary)
        self.assertIn("Контейнер app-1", text)
        self.assertIn("Пропущено по выбору", text)
        self.assertNotIn("INCOMPLETE", text)

    def test_cve_comparison_keeps_observations_and_requires_exact_identity(self):
        from aidefender.model import DependencyFinding

        def hit(engine, kind, path, *, ecosystem="Debian:12", version="1.0", cve="CVE-2099-00101"):
            return DependencyFinding(f"{engine}-{cve}", "high", path, 1, "Fixture", "Review",
                                     ecosystem, "fixture", version, context=(kind,),
                                     evidence_locations=((kind, path),))

        project = (hit("OSV", "lock", "fixture.lock"), hit("TRIVY", "image", "fixture.tar"))
        docker = (
            hit("OSV", "container", "Контейнер app"),
            hit("OSV", "container", "Контейнер different-version", version="1.1"),
            hit("OSV", "container", "Контейнер different-ecosystem", ecosystem="Debian:11"),
            hit("OSV", "container", "Контейнер different-cve", cve="CVE-2099-00102"),
            hit("OSV", "host", "Пакеты ОС по SSH"),
        )
        scope, group = reports.compare_cve_evidence(project, docker)
        self.assertIn("Происхождение запущенного образа этим сравнением не проверялось", scope)
        self.assertEqual(len(group.rows), 1)
        self.assertTrue(group.caption.startswith("CVE-2099-00101 · "))
        for text in (group.rows[0], "\n".join(group.full)):
            self.assertIn("CVE-2099-00101", text)
            self.assertIn("lock-файле или списке фиксированных зависимостей · fixture.lock", text)
            self.assertIn("сохранённом образе · fixture.tar", text)
            self.assertIn("наблюдавшемся контейнере · Контейнер app", text)
            self.assertNotIn("different-", text)
            self.assertNotIn("Пакеты ОС по SSH", text)
        self.assertIn("совпадений по этим признакам нет", reports.compare_cve_evidence(project, docker[1:])[-1])

    def test_only_selected_collectors_run_and_report_progress(self):
        for flags in ((True, False, False), (False, True, False), (False, False, True),
                      (False, True, True), (True, False, True), (True, True, False), (True, True, True)):
            web, ssh, docker = flags
            with self.subTest(flags=flags):
                target = selected_target("example.test" if web else "", "operator@fixture:2200",
                                         web=web, ssh=ssh, docker=docker)
                events = []
                with patch.object(server_check, "_inspect_web", return_value=Check()) as site_check, \
                        patch.object(server_check, "_inspect_ssh", return_value=Check()) as ssh_check, \
                        patch.object(server_check, "_inspect_docker", return_value=Check(containers=0)) as docker_check:
                    report = check_server(target, progress=lambda key, result: events.append(key))
                self.assertEqual((site_check.call_count, ssh_check.call_count, docker_check.call_count), flags)
                self.assertCountEqual(events, [key for key, enabled in zip(("web", "ssh", "docker"), flags) if enabled])
                self.assertEqual(tuple(getattr(report, key) is not None for key in ("web", "ssh", "docker")), flags)
        with self.assertRaisesRegex(ValueError, "selection"):
            selected_target("example.test", "", web=False, ssh=False, docker=False)
        with self.assertRaisesRegex(ValueError, "web_domain"):
            selected_target("192.0.2.1", "", web=True, ssh=False, docker=False)
        # An unused SSH value cannot trigger an SSH parse or connection.
        self.assertEqual(selected_target("example.test", "bad --argument", web=True, ssh=False, docker=False).web,
                         "https://example.test/")


@unittest.skipUnless(os.environ.get("AIDEFENDER_TEST_TK") == "1", "enable the interactive Tk test environment")
class NativeDesktop(unittest.TestCase):
    def setUp(self):
        from aidefender import desktop
        self.desktop = desktop
        self.root = desktop.tk.Tk()
        self.addCleanup(self.root.destroy)
        self.errors = []
        self.root.report_callback_exception = lambda *exc: self.errors.append(exc)
        self.window = desktop._Window(self.root)
        self.window.check_server_cve = False
        self.root.update()

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def pump(self, condition):
        until = monotonic() + 8
        while monotonic() < until:
            self.root.update()
            if condition():
                return
            sleep(0.01)
        self.fail(f"Timed out while waiting for Tk, errors={self.errors}")

    def test_project_cancel_keeps_previous_complete_baseline(self):
        marker = threading.Event()
        previous = object()
        self.window.project_baseline = previous

        def scan(*args, **kwargs):
            from aidefender.scan_control import checkpoint, current_cancel
            marker.set()
            current_cancel.get().wait(7)
            checkpoint()
            self.fail("caption click did not cancel the project scan")

        with TemporaryDirectory() as folder, patch.object(self.desktop, "scan_project", side_effect=scan):
            self.window.start(Path(folder))
            self.pump(marker.is_set)
            self.assertTrue(self.window.cancel_scan.winfo_ismapped())
            self.window.cancel_scan.invoke()
            self.pump(lambda: not self.window.running)
        self.assertEqual(self.window.status.cget("text"), "Проверка отменена")
        self.assertIs(self.window.project_baseline, previous)
        self.assertFalse(self.window.cancel_scan.winfo_ismapped())

    def test_late_project_cancel_discards_formatted_result_and_keeps_baseline(self):
        win = self.window
        previous = (None, Scan(scanned=1))
        win.project_baseline = previous
        rendering = threading.Event()
        finish_rendering = threading.Event()
        render_report = self.desktop._report

        def report(*args, **kwargs):
            rendering.set()
            if not finish_rendering.wait(5):
                raise TimeoutError("report render test did not resume")
            return render_report(*args, **kwargs)

        with TemporaryDirectory() as folder, \
                patch.object(self.desktop, "scan_project", return_value=Scan(scanned=2)), \
                patch.object(self.desktop, "_report", side_effect=report):
            win.start(Path(folder))
            try:
                self.pump(rendering.is_set)
                self.assertTrue(win.cancel_scan.winfo_ismapped())
                win.cancel_scan.invoke()
            finally:
                finish_rendering.set()
            self.finish()
        self.assertEqual(win.status.cget("text"), "Проверка отменена")
        self.assertIs(win.project_baseline, previous)
        self.assertNotIn("Файлов прочитано 2", win.clipboard_text)

    def test_cancel_during_analyzer_install_failure_does_not_start_server_check(self):
        win = self.window
        setup = self.desktop.analyzer_setup
        installing = threading.Event()
        fail_install = threading.Event()

        def install(*_args):
            installing.set()
            if not fail_install.wait(5):
                raise TimeoutError("analyzer install test did not resume")
            raise OSError("fixture install failure")

        win.tabs.select(win.site)
        self.root.update()
        win.remote_option.invoke()
        win.ssh_value.set("deploy@fixture")
        win.extended.set(True)
        with (
            patch.object(setup, "enabled", return_value=True),
            patch.object(setup, "plan", return_value=setup.SetupPlan(("osv",), (), False, 0, 0, 0)),
            patch.object(setup, "install", side_effect=install),
            patch.object(self.desktop.messagebox, "askyesno", return_value=True),
            patch.object(self.desktop, "check_server", return_value=ServerReport(None, Check(), Check())) as check,
        ):
            win.site_button.invoke()
            try:
                self.pump(installing.is_set)
                self.assertTrue(win.cancel_scan.winfo_ismapped())
                win.cancel_scan.invoke()
            finally:
                fail_install.set()
            self.finish()
        check.assert_not_called()
        self.assertEqual(win.status.cget("text"), "Проверка отменена")

    def test_update_button_is_only_visible_with_a_new_release(self):
        manager = self.window.updater
        self.assertFalse(manager.button.winfo_ismapped())
        for release in (None, self.desktop.updates.Release("90.0.0"), None):
            with patch.object(self.desktop.updates, "latest_release", return_value=release):
                manager.check(automatic=True)
                self.pump(lambda: manager.timer is None)
            self.root.update()
            self.assertEqual(bool(manager.button.winfo_ismapped()), release is not None)

    def test_extended_scan_prepares_only_after_consent_then_reuses_the_pack(self):
        calls = []
        self.window.extended.set(True)

        def prepare(_setup, progress):
            calls.append("prepare")
            progress("ruff")

        def scan(*_args, **_kwargs):
            calls.append("scan")
            return Scan(scanned=1)

        setup = self.desktop.analyzer_setup
        with TemporaryDirectory() as folder, \
                patch.object(setup, "enabled", return_value=True), \
                patch.object(setup, "plan", side_effect=(
                    setup.SetupPlan(("ruff",), (), False, 10_000_000, 20_000_000, 0),
                    setup.SetupPlan((), (), False, 0, 0, 0),
                )), \
                patch.object(setup, "install", side_effect=prepare), \
                patch.object(self.desktop.messagebox, "askyesno", return_value=True) as consent, \
                patch.object(self.desktop, "scan_project", side_effect=scan):
            for _ in range(2):
                self.window.start(Path(folder))
                self.pump(lambda: not self.window.running)
        consent.assert_called_once()
        self.assertEqual(calls, ["prepare", "scan", "scan"])

    def test_update_manager_installs_alongside_and_shows_release_notes(self):
        updates = self.desktop.updates
        release = updates.Release("90.0.0", "archive.zip", notes="Описание тестового релиза")
        launcher = Path("installed") / "AI-Defender.exe"
        manager = self.window.updater
        with patch.object(updates, "latest_release", return_value=release), \
                patch.object(updates, "install_release", return_value=launcher) as install, \
                patch.object(updates, "launch_update") as launch:
            with patch.object(self.desktop.sys, "frozen", True, create=True):
                manager.check(automatic=True)
                manager.open()
                self.pump(lambda: manager.action.cget("text") == "Установить")
            install.assert_not_called()
            self.assertIn("90.0.0", manager.status.cget("text"))
            self.assertTrue(manager.options.winfo_ismapped())
            self.assertEqual(manager.mode.get(), "alongside")
            manager.action.invoke()
            self.pump(lambda: manager.action.cget("text") == "Запустить новую версию")
            install.assert_called_once_with(release, Path(sys.executable), replace=False,
                                            progress=ANY, cancelled=ANY)
            launch.assert_not_called()
            self.assertIn("Что нового", manager.status.cget("text"))
            self.assertIn(release.notes, manager.notes.get("1.0", "end"))
            manager.action.invoke()
            launch.assert_called_once_with(launcher)

    def test_update_manager_launches_verified_setup_without_opening_a_browser(self):
        updates = self.desktop.updates
        release = updates.Release("90.0.0", "AI-Defender-90.0.0-windows-x64-Setup.exe", size=1024)
        launcher = Path("staged") / release.filename
        manager = self.window.updater
        manager.release = release
        with patch.object(updates, "install_release", return_value=launcher) as install, \
                patch.object(updates, "launch_native") as launch, \
                patch("aidefender.update_dialog.webbrowser.open") as browser, \
                patch.object(self.root, "destroy") as close:
            with patch.object(self.desktop.sys, "frozen", True, create=True):
                manager.open()
                self.root.update()
            self.assertEqual(manager.action.cget("text"), "Установить")
            self.assertFalse(manager.options.winfo_ismapped())
            self.window.running = True
            manager.action.invoke()
            install.assert_not_called()
            self.window.running = False
            manager.action.invoke()
            self.pump(lambda: close.called)
            install.assert_called_once_with(release, Path(sys.executable), replace=False,
                                            progress=ANY, cancelled=ANY)
            launch.assert_called_once_with(release, launcher)
            browser.assert_not_called()

    def test_update_progress_and_cancel_return_manager_to_a_retryable_state(self):
        updates = self.desktop.updates
        release = updates.Release("90.0.0", "archive.zip", size=4 * 1024**2)
        manager = self.window.updater
        manager.release = release
        allow_cancel = threading.Event()

        def install(*args, progress, cancelled, **kwargs):
            progress("download", release.size // 2, release.size)
            if not allow_cancel.wait(8) or not cancelled():
                raise AssertionError("Cancellation not received")
            raise updates.UpdateError("cancelled")

        with patch.object(updates, "install_release", side_effect=install), \
                patch.object(updates, "launch_update") as launch:
            with patch.object(self.desktop.sys, "frozen", True, create=True):
                manager.open()
            manager.action.invoke()
            self.pump(lambda: "50%" in manager.status.cget("text"))
            self.assertIn("2.0 из 4.0", manager.status.cget("text"))
            self.assertTrue(manager.progress.winfo_ismapped())
            self.assertTrue(manager.action.instate(["disabled"]))
            manager.close_button.invoke()
            self.assertIn("Отменяю", manager.status.cget("text"))
            allow_cancel.set()
            self.pump(lambda: "отменено" in manager.status.cget("text"))
            self.assertFalse(manager.progress.winfo_ismapped())
            self.assertFalse(manager.action.instate(["disabled"]))
            self.assertEqual(manager.action.cget("text"), "Установить")
            launch.assert_not_called()

    def test_update_manager_hands_off_replacement_after_scan_finishes(self):
        updates = self.desktop.updates
        release = updates.Release("90.0.0", "archive.zip", notes="Что изменилось")
        launcher = Path("staged") / "AI-Defender.exe"
        manager = self.window.updater
        manager.release = release
        with patch.object(updates, "install_release", return_value=launcher) as install, \
                patch.object(updates, "launch_update") as launch, patch.object(self.root, "destroy") as close:
            with patch.object(self.desktop.sys, "frozen", True, create=True):
                manager.open()
            manager.mode.set("replace")
            manager.action.invoke()
            self.pump(lambda: manager.action.cget("text") == "Заменить и перезапустить")
            install.assert_called_once_with(release, Path(sys.executable), replace=True,
                                            progress=ANY, cancelled=ANY)
            self.window.running = True
            manager.action.invoke()
            launch.assert_not_called()
            self.window.running = False
            manager.action.invoke()
            launch.assert_called_once_with(launcher, "--finish-update", str(os.getpid()),
                                           sys.executable, updates.launcher_digest(Path(sys.executable)), release.notes)
            close.assert_called_once_with()

    def test_site_checks_the_address_without_server_or_import_actions(self):
        from aidefender.tool_rules import ToolRun

        window = self.window
        window.tabs.select(window.site)
        self.root.update()
        self.assertFalse(window.extra_option.winfo_ismapped())
        self.assertFalse(hasattr(window, "frame_option"))
        window.site_value.set("https://example.test?unexpected")
        with patch.object(self.desktop, "check_site") as check:
            window.site_button.invoke()
            check.assert_not_called()
        result = Check(tools=(ToolRun("nuclei", "completed", 2),
                              ToolRun("mdn", "completed", 5),
                              ToolRun("connection", "completed", 1, details=("1.3", "24.01.2027", "40"))))
        with patch.object(self.desktop, "check_site", return_value=result) as check, \
             patch.object(self.desktop, "check_server") as server:
            window.site_value.set("example.test")
            window.site_button.invoke()
            self.finish()
            check.assert_called_once_with("https://example.test/")
            server.assert_not_called()
            for item in ("HTTPS-ответов 1", "MDN HTTP Observatory", "Модуль Nuclei", "TLS 1.3"):
                self.assertIn(item, window.clipboard_text)
            self.assertNotIn("SSH", window.clipboard_text)
            window.site_value.set("other.example.test")
            self.assertNotIn("MDN HTTP Observatory", window.clipboard_text)

    def finish(self):
        self.pump(lambda: not self.window.running)
        self.root.update()
        self.assertFalse(self.window.progress.winfo_ismapped())
        self.assertFalse(self.window.copy.instate(["disabled"]))

    def test_saved_report_navigation_and_privacy_without_a_header_menu(self):
        from test_nuclei_report import captured

        win = self.window
        self.root.geometry("600x535")
        header, = win.body.grid_slaves(row=0, column=0)
        self.assertNotIn("TMenubutton", {widget.winfo_class() for widget in header.winfo_children()})
        with TemporaryDirectory() as tmp, patch.object(self.root, "clipboard_get") as read, \
                patch.object(self.desktop, "check_server", side_effect=AssertionError) as remote:
            win.tabs.select(win.site)
            self.root.update()
            read.assert_not_called()
            self.assertFalse(win.extra_option.winfo_ismapped())
            self.assertGreater(win.report.winfo_height(), 40)
            path = Path(tmp, "private-fixture.log")
            path.write_text(captured(), encoding="utf-8")
            win.start_input(path)
            self.assertTrue(win.running)
            self.assertEqual(win.tabs.tab(win.project, "state"), "disabled")
            self.finish()
            read.assert_not_called()
            remote.assert_not_called()
            self.assertIn("Совпадений 31", win.clipboard_text)
            self.assertIn("Разобрать 1", win.clipboard_text)
            self.assertIn("Заголовки 5", win.clipboard_text)
            self.assertIn("Для справки 25", win.clipboard_text)
            self.assertIn("'unsafe-inline'", win.clipboard_text)
            self.assertIn("1.2, 1.3", win.clipboard_text)
            self.assertNotIn("DO-NOT-EXPORT", win.clipboard_text)
            self.assertNotIn("private-fixture", win.clipboard_text)
            self.assertNotIn("private@example", win.clipboard_text)
            path.write_text(captured().replace("31 matches", "32 matches"), encoding="utf-8")
            win.start_input(path)
            self.finish()
            self.assertIn("Разбор неполный", win.clipboard_text)
            self.assertIn("32", win.clipboard_text)
            self.assertNotIn("private-fixture", win.clipboard_text)
            win.tabs.select(win.project)
            self.root.update()
            self.assertTrue(win.extra_option.winfo_ismapped())
            self.assertFalse(win.clipboard_text)
            win.tabs.select(win.site)
            self.root.update()
            self.assertIn("Разбор неполный", win.clipboard_text)
            read.assert_not_called()

    def test_explorer_opens_a_dropped_report_in_the_right_tab_without_scanning_it(self):
        from test_nuclei_report import captured

        win = self.window
        with TemporaryDirectory() as tmp, patch.object(self.desktop, "scan_project") as scan, \
             patch.object(self.root, "clipboard_get") as clipboard:
            path = Path(tmp, "report.TXT")
            path.write_text(captured(), encoding="utf-16")
            win.start_input(path)
            self.finish()
            self.assertEqual(win.current, "site")
            self.assertIn("Совпадений 31", win.clipboard_text)
            self.assertNotIn("DO-NOT-EXPORT", win.clipboard_text)
            scan.assert_not_called()
            clipboard.assert_not_called()

    def test_optional_tools_cannot_turn_missing_coverage_into_a_clean_report(self):
        win = self.window
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {"AIDEFENDER_TOOLS_DIR": str(Path(tmp, "empty"))}):
            Path(tmp, "code.py").write_text("x = 1\n", encoding="utf-8")
            self.assertFalse(win.extended.get())
            win.extra_option.invoke()
            win.start(Path(tmp))
            self.assertTrue(win.extra_option.instate(["disabled"]))
            self.finish()
            self.assertIn("Проверка неполная", win.clipboard_text)
            self.assertIn("Ruff", win.clipboard_text)
            self.assertNotIn("Замечаний по текущим правилам нет", win.clipboard_text)
            win.extra_option.invoke()
            self.assertFalse(win.clipboard_text)
            win.again.invoke()
            self.finish()
            self.assertIn("Замечаний по текущим правилам нет", win.clipboard_text)
            self.assertNotIn("Ruff", win.clipboard_text)
            win.tabs.select(win.site)
            self.root.update()
            win.remote_option.invoke()
            win.extra_option.invoke()
            win.ssh_value.set("deploy@host")
            self.assertFalse(hasattr(win, "frame_option"))
            with patch.object(self.desktop, "check_server", return_value=ServerReport(None, Check(), Check())) as run:
                win.site_button.invoke()
                self.finish()
                self.assertTrue(run.call_args.args[0].extended)
                self.assertNotIn("iframe", win.clipboard_text)
            win.extra_option.invoke()
            self.assertFalse(win.clipboard_text)

    def test_real_folder_dialog_result_repeat_clean_incomplete_and_copy(self):
        win = self.window
        with TemporaryDirectory(prefix="project space ") as temp:
            config = Path(temp, ".npmrc")
            config.write_text("strict-ssl=false\n", encoding="utf-8")
            with patch.object(self.desktop.filedialog, "askdirectory", return_value=temp):
                win.choose.invoke()
            self.assertTrue(win.running)
            self.assertTrue(win.choose.instate(["disabled"]))
            self.finish()
            self.assertIn(".npmrc:1", win.report.get("1.0", "end"))
            self.assertIn("Как исправить", win.clipboard_text)
            self.assertIn("CFG-PACKAGE-TLS-VERIFY-OFF", win.clipboard_text)
            self.assertTrue(win.report.tag_ranges("high"))
            with patch.object(self.root, "clipboard_clear") as clear, patch.object(self.root, "clipboard_append") as put:
                win.copy.invoke()
                clear.assert_called_once()
                put.assert_called_once_with(win.clipboard_text)
            config.write_text("strict-ssl=true\n", encoding="utf-8")
            win.again.invoke()
            self.finish()
            self.assertIn("Замечаний по текущим правилам нет", win.clipboard_text)
            self.assertIn("Ушло из отчёта 1", win.clipboard_text)
            self.assertNotIn("CFG-PACKAGE", win.report.get("1.0", "end"))
            config.write_bytes(b"\xff")
            win.again.invoke()
            self.finish()
            self.assertIn("Проверка неполная", win.clipboard_text)
            self.assertIn("UTF-8", win.clipboard_text)
            self.assertIn("Замечаний 0", win.clipboard_text)
            previous = win.clipboard_text
            win.tabs.select(win.site)
            self.root.update()
            self.assertEqual(win.clipboard_text, "")
            win.tabs.select(win.project)
            self.root.update()
            self.assertEqual(win.clipboard_text, previous)

    def test_save_uses_full_utf8_report_and_cancellation_preserves_file(self):
        from aidefender.model import DependencyFinding

        win = self.window
        self.assertTrue(win.save.instate(["disabled"]))
        finding = DependencyFinding("OSV-CVE-2099-00101", "high", "requirements.txt", 1, "Причина", "Обнови",
                                    "PyPI", "fixture", "1.0")
        win._display("Папка", *reports._report(Scan(scanned=1, findings=[finding]), fold_dependencies=True))
        self.assertNotIn("OSV-CVE", win.report.get("1.0", "end"))
        with TemporaryDirectory() as folder:
            target = Path(folder, "отчёт.txt")
            with patch.object(self.desktop.filedialog, "asksaveasfilename", return_value=str(target)):
                win.save.invoke()
            self.assertEqual(target.read_text(encoding="utf-8"), win.clipboard_text)
            self.assertIn("OSV-CVE-2099-00101", win.clipboard_text)
            self.assertIn("CVE в сохранённых образах", win.clipboard_text)
            with patch.object(self.desktop.filedialog, "asksaveasfilename", return_value=""):
                win.save.invoke()
            self.assertEqual(list(Path(folder).iterdir()), [target])
            self.assertEqual(target.read_text(encoding="utf-8"), win.clipboard_text)

    def test_dependency_groups_start_collapsed_expand_independently_and_copy_all(self):
        from aidefender.model import DependencyFinding

        win = self.window
        self.root.geometry("600x535")
        findings = [
            DependencyFinding("OSV-CVE-2099-00101", "high", "requirements.txt", 1, "package a text", "Fix a",
                              "PyPI", "fixture", "1.0"),
            DependencyFinding("OSV-CVE-2099-00102", "low", "app/requirements.txt", 1, "package a text", "Fix a",
                              "PyPI", "fixture", "1.0"),
            DependencyFinding("OSV-CVE-2099-00201", "medium", "requirements.txt", 1, "package b text", "Fix b",
                              "PyPI", "fixture", "2.0"),
        ]
        win._display("Project", *reports._report(Scan(scanned=2, findings=findings), fold_dependencies=True))
        self.root.update()
        buttons = {str(self.root.nametowidget(str(path))["text"]): self.root.nametowidget(str(path))
                   for path in win.report.window_names()}
        self.assertEqual(len(buttons), 2)
        first = next(w for label, w in buttons.items() if "1.0" in label)
        second = next(w for label, w in buttons.items() if "2.0" in label)
        self.assertTrue(str(first["text"]).startswith("▸"))
        self.assertIn("· 2 · Высокий риск", str(first["text"]))
        visible = lambda: win.report.get("1.0", "end")
        self.assertNotIn("CVE-", visible())
        self.assertIn("OSV-CVE-2099-00201", win.clipboard_text)
        first.invoke()
        self.assertIn("CVE-2099-00101", visible())
        self.assertIn("CVE-2099-00102", visible())
        self.assertNotIn("CVE-2099-00201", visible())
        second.invoke()
        first.invoke()
        self.assertNotIn("CVE-2099-00101", visible())
        self.assertIn("CVE-2099-00201", visible())
        with patch.object(self.root, "clipboard_clear"), patch.object(self.root, "clipboard_append") as copy:
            win.copy.invoke()
            copy.assert_called_once_with(win.clipboard_text)
        self.assertIn("Fix a", win.clipboard_text)
        win._display("New scan", *reports._report(Scan(scanned=2, findings=findings), fold_dependencies=True))
        self.assertNotIn("CVE-", visible())
        self.assertEqual(len(win.report.window_names()), 2)

    def test_server_reports_collapse_installed_package_findings_in_place(self):
        from aidefender.model import DependencyFinding

        win = self.window
        win.check_server_cve = True
        win.tabs.select(win.site)
        self.root.update()
        win.remote_option.invoke()
        win.ssh_value.set("deploy@demo")
        finding = DependencyFinding("OSV-CVE-2099-00101", "high", "Контейнер app", 1, "Affected package", "Update",
                                    "Debian:12", "fixture", "1.0", ("Контейнер app",))
        result = ServerReport(None, Check(), Check((finding,), containers=1))
        with patch.object(self.desktop, "check_server", return_value=result) as dispatch:
            win.site_button.invoke()
            self.finish()
        self.assertTrue(dispatch.call_args.args[0].check_cve)
        self.assertFalse(dispatch.call_args.args[0].include_web)
        self.assertEqual(len(win.tabs.tabs()), 2)
        buttons = win.report.window_names()
        self.assertEqual(len(buttons), 1)
        self.assertNotIn("CVE-2099-00101", win.report.get("1.0", "end"))
        self.root.nametowidget(str(buttons[0])).invoke()
        self.assertIn("CVE-2099-00101", win.report.get("1.0", "end"))
        self.assertIn("Контейнер app", win.clipboard_text)

    def test_server_can_compare_cve_evidence_after_confirmation(self):
        from aidefender.model import DependencyFinding

        win = self.window
        project = DependencyFinding("TRIVY-CVE-2099-00101", "high", "saved.tar", 1, "Project", "Review",
                                    "Debian:12", "fixture", "1.0", context=("image",),
                                    evidence_locations=(("image", "saved.tar"),))
        docker = DependencyFinding("OSV-CVE-2099-00101", "high", "Контейнер app", 1, "Docker", "Review",
                                   "Debian:12", "fixture", "1.0", context=("container",),
                                   evidence_locations=(("container", "Контейнер app"),))
        with TemporaryDirectory() as folder, \
                patch.object(self.desktop, "scan_project", return_value=Scan(scanned=1, findings=[project])):
            win.start(Path(folder))
            self.finish()
            self.assertFalse(win.correlate.winfo_ismapped())
        win.tabs.select(win.site)
        self.root.update()
        win.remote_option.invoke()
        win.ssh_value.set("deploy@fixture")
        collected = ServerReport(None, Check(), Check((docker,), containers=1))
        with patch.object(self.desktop, "check_server", return_value=collected):
            win.site_button.invoke()
            self.finish()
        self.assertTrue(win.correlate.winfo_ismapped())
        self.assertNotIn("saved.tar", win.clipboard_text)
        with patch.object(self.desktop.messagebox, "askyesno", return_value=False) as confirm:
            win.correlate.invoke()
        self.assertIn("deploy@fixture", confirm.call_args.args[1])
        self.assertNotIn("saved.tar", win.clipboard_text)
        with patch.object(self.desktop.messagebox, "askyesno", return_value=True):
            win.correlate.invoke()
        self.assertIn("Совпадения CVE между проектом и Docker", win.clipboard_text)
        self.assertIn("сохранённом образе · saved.tar", win.clipboard_text)
        self.assertIn("наблюдавшемся контейнере · Контейнер app", win.clipboard_text)
        confirmed_report = win.clipboard_text
        win.tabs.select(win.project)
        self.root.update()
        win.tabs.select(win.site)
        self.root.update()
        self.assertEqual(win.clipboard_text, confirmed_report)
        with TemporaryDirectory() as folder:
            output = Path(folder, "report.txt")
            with patch.object(self.desktop.filedialog, "asksaveasfilename", return_value=str(output)):
                win.save.invoke()
            self.assertEqual(output.read_text(encoding="utf-8"), confirmed_report)
            win.tabs.select(win.project)
            self.root.update()
            with patch.object(self.desktop, "scan_project", return_value=Scan(scanned=1)):
                win.start(Path(folder))
                self.finish()
        win.tabs.select(win.site)
        self.root.update()
        self.assertNotIn("saved.tar", win.clipboard_text)
        self.assertIn("Контейнер app", win.clipboard_text)
        self.assertFalse(win.correlate.winfo_ismapped())

    def test_selecting_a_project_runs_prepared_osv_without_a_mode_change(self):
        from aidefender.tool_files import OSV_FILE, tools_dir
        from test_osv_scanner import fixture_database

        if not (tools_dir() / "osv" / OSV_FILE.filename).is_file():
            self.skipTest("the prepared pinned Windows OSV binary is required")
        win = self.window
        self.assertFalse(win.extended.get())
        with TemporaryDirectory() as name:
            root = Path(name)
            work = root / "project"
            work.mkdir()
            pins = work / "requirements.txt"
            fixture_database(root / "db")
            with patch.dict(os.environ, {"AIDEFENDER_OSV_CACHE": str(root / "db")}):
                pins.write_text("ad-fixture-only==1.0.0\n", encoding="utf-8")
                with patch.object(self.desktop.filedialog, "askdirectory", return_value=str(work)):
                    win.choose.invoke()
                self.finish()
                self.assertIn("OSV-CVE-2099-00001", win.clipboard_text)
                self.assertNotIn("CVE-2099-00001", win.report.get("1.0", "end"))
                self.assertTrue(win.report.window_names())
                self.assertIn("ad-fixture-only 1.0.0", win.clipboard_text)
                self.assertIn("Версий проверено 1", win.clipboard_text)
                self.assertEqual(len(win.tabs.tabs()), 2)
                pins.write_text("ad-fixture-only==1.0.1\n", encoding="utf-8")
                win.again.invoke()
                self.finish()
                self.assertIn("Ушло из отчёта 1", win.clipboard_text)
                self.assertNotIn("OSV-CVE-2099-00001", win.report.get("1.0", "end"))
                self.assertIn("Версий проверено 1, совпадений 0", win.clipboard_text)

    def test_progress_updates_inside_the_event_loop(self):
        win = self.window
        gate = threading.Event()

        def wait_for_progress(path, *, progress, **options):
            progress(17, 3)
            gate.wait(5)
            return Scan(scanned=18)

        with patch.object(self.desktop, "scan_project", side_effect=wait_for_progress):
            win.start(Path("fixture"))
            try:
                self.pump(lambda: "17" in win.summary.cget("text"))
                self.assertTrue(win.running)
                self.assertTrue(win.progress.winfo_ismapped())
                self.assertTrue(win.copy.instate(["disabled"]))
            finally:
                gate.set()
            self.finish()
        self.assertIn("18", win.summary.cget("text"))

    def test_server_form_real_dispatch_with_synthetic_results(self):
        win = self.window
        win.tabs.select(win.site)
        self.root.update()
        self.assertEqual(win.current, "site")
        self.assertEqual(len(win.tabs.tabs()), 2)
        self.assertFalse(win.server.winfo_ismapped())
        win.remote_option.invoke()
        self.root.update()
        self.assertTrue(win.server.winfo_ismapped())
        win.ssh_tooltip.show()
        self.root.update()
        self.assertTrue(win.ssh_tooltip.popup.winfo_viewable())
        self.assertEqual(win.ssh_tooltip.anchor.cget("text"), "Формат")
        self.assertIn("deploy@server.example.com:2222", win.ssh_tooltip.text)
        win.ssh_tooltip.hide()
        win.site_value.set("example.test")
        win.ssh_value.set("deploy@host:2222")
        gate = threading.Event()
        examples = Path(__file__).resolve().parents[1] / "examples"
        ssh = (examples / "ssh-snapshot.txt").read_text(encoding="utf-8")
        ssh = ssh.replace("permitrootlogin no", "permitrootlogin yes")
        if "kbdinteractiveauthentication" not in ssh:
            ssh += "\nkbdinteractiveauthentication no"

        def capture(args, timeout):
            if "sshd -T" in args[-1]:
                return 0, ssh.encode(), b""
            gate.wait(5)
            return 20, b"", b""

        with patch.object(server_check, "_inspect_web", return_value=Check()) as website, \
                patch.object(server_check, "_tool", side_effect=lambda name: name), \
                patch.object(server_check, "_run", side_effect=capture) as calls:
            win.site_button.invoke()
            try:
                self.pump(lambda: "2 из 3" in win.summary.cget("text"))
                self.assertEqual(float(win.progress["value"]), 2)
            finally:
                gate.set()
            self.finish()
            expected_options = {} if sys.platform == "linux" else {"site": True}
            website.assert_called_once_with("https://example.test/", **expected_options)
            self.assertEqual(calls.call_count, 2)
            self.assertIn("SSH-SNAPSHOT-ROOT-LOGIN", win.clipboard_text)
            self.assertIn("deploy@host", win.clipboard_text)
            self.assertIn("На сервере не найдена команда Docker", win.clipboard_text)
            self.assertIn("Проверка неполная", win.clipboard_text)
            win.docker_option.invoke()
            self.assertEqual(win.clipboard_text, "")
            win.ssh_option.invoke()
            self.assertTrue(win.choose_key.instate(["disabled"]))
            with patch.object(self.desktop, "check_site", return_value=Check()) as only_site:
                win.site_button.invoke()
                self.finish()
                only_site.assert_called_once_with("https://example.test/")
            self.assertNotIn("SSH", win.clipboard_text)
            self.assertNotIn("Пропущено по выбору", win.clipboard_text)
            self.assertEqual(calls.call_count, 2)
            win.site_value.set("")
            win.site_button.invoke()
            self.assertFalse(win.running)
            self.assertIn("выбери проверку", win.form_notice.cget("text"))

    def test_all_seven_selections_in_one_form(self):
        win = self.window
        win.tabs.select(win.site)
        self.root.update()
        win.remote_option.invoke()
        win.ssh_value.set("deploy@fixture:2222")
        names = ("Сайт", "SSH", "Docker")
        for mask in range(1, 8):
            flags = [bool(mask & (1 << index)) for index in range(3)]
            with self.subTest(flags=flags):
                win.site_value.set("example.test" if flags[0] else "")
                for variable, widget, active in zip((win.include_ssh, win.include_docker), win.options, flags[1:]):
                    if variable.get() != active:
                        widget.invoke()
                self.root.update()
                self.assertEqual(win.clipboard_text, "")
                self.assertEqual(win.choose_key.instate(["disabled"]), not any(flags[1:]))
                with patch.object(server_check, "_inspect_web", return_value=Check()) as web, \
                        patch.object(server_check, "_inspect_ssh", return_value=Check()) as ssh, \
                        patch.object(server_check, "_inspect_docker", return_value=Check(containers=0)) as docker:
                    win.site_button.invoke()
                    self.finish()
                self.assertEqual([web.call_count, ssh.call_count, docker.call_count], flags)
                if flags == [True, False, False]:
                    self.assertIn("HTTPS-ответов 1", win.clipboard_text)
                else:
                    self.assertIn(f"Завершено {sum(flags)} из {sum(flags)}", win.clipboard_text)
                    for name, enabled in zip(names, flags):
                        self.assertEqual(f"{name}  ·  Проверено" in win.clipboard_text, enabled)
                self.assertNotIn("Пропущено по выбору", win.clipboard_text)
                if flags[2]:
                    self.assertIn("Нет запущенных контейнеров", win.clipboard_text)

    def test_validation_key_selection_and_compact_geometry(self):
        win = self.window
        self.root.geometry("600x535")
        win.tabs.select(win.site)
        self.root.update()
        win.remote_option.invoke()
        with patch.object(server_check, "_run") as process:
            win.site_value.set("http://example.test")
            win.ssh_value.set("user@fixture:22")
            win.site_button.invoke()
            self.assertIn("HTTPS", win.form_notice.cget("text"))
            win.site_value.set("")
            win.docker_option.invoke()
            win.ssh_value.set("")
            win.ssh_target.insert(0, "user@fixture:99999")
            win.site_button.invoke()
            self.assertIn("порт", win.form_notice.cget("text"))
            win.ssh_target.delete(0, "end")
            win.ssh_target.insert(0, "user@fixture:2222")
            with TemporaryDirectory() as temp:
                key = Path(temp, "synthetic key")
                key.write_text("fixture only", encoding="utf-8")
                with patch.object(self.desktop.filedialog, "askopenfilename", return_value=str(key) + ".pub"):
                    win.choose_key.invoke()
                self.assertIn(".pub", win.form_notice.cget("text"))
                with patch.object(self.desktop.filedialog, "askopenfilename", return_value=str(key)), \
                        patch.object(server_check, "_inspect_ssh", return_value=Check()) as inspect:
                    win.choose_key.invoke()
                    self.finish()
                    inspect.assert_called_once_with("user@fixture", 2222, key)
                self.assertNotIn(str(key), win.clipboard_text)
            process.assert_not_called()
        for widget in (win.site_address, win.ssh_target, win.choose_key, win.site_button, win.copy, win.report):
            self.assertTrue(widget.winfo_ismapped())
            self.assertLessEqual(widget.winfo_rootx() + widget.winfo_width(), self.root.winfo_rootx() + self.root.winfo_width())
            self.assertLessEqual(widget.winfo_rooty() + widget.winfo_height(), self.root.winfo_rooty() + self.root.winfo_height())
        self.assertGreater(win.report.winfo_height(), 40)
