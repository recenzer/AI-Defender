"""Check optional CLI registration without editing the user's environment."""
from contextlib import nullcontext
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from aidefender import cli_path


class CliPathTests(unittest.TestCase):
    def test_windows_path_preserves_existing_entries_and_avoids_duplicates(self):
        target = r"C:\Users\Example\Apps\AI-Defender"
        existing = r"%USERPROFILE%\bin;C:\Tools"
        added = cli_path._windows_path_parts(existing, target)
        self.assertEqual(added, f"{existing};{target}")
        self.assertEqual(cli_path._windows_path_parts(added, target.lower()), added)
        self.assertEqual(cli_path._windows_path_parts(added, target, remove=True), existing)
        with patch.dict(os.environ, {"USERPROFILE": r"C:\Users\Example"}):
            existing = r"%USERPROFILE%\Apps\AI-Defender"
            self.assertEqual(cli_path._windows_path_parts(existing, target), existing)

    def test_windows_uninstall_removes_only_an_owned_entry(self):
        target = r"C:\Users\Example\Apps\AI-Defender"
        relocated = r"C:\Apps\AI-Defender"
        trailing = r"C:\New"
        original = r"%USERPROFILE%\bin"
        user_environment = {"Path": (original, 2)}
        installation = {}

        def query(key, name):
            try:
                return key[name]
            except KeyError:
                raise FileNotFoundError(name) from None

        def write(key, name, reserved, kind, value):
            key[name] = (value, kind)

        registry = SimpleNamespace(
            HKEY_CURRENT_USER=0, KEY_READ=1, KEY_SET_VALUE=2, REG_SZ=1, REG_EXPAND_SZ=2,
            CreateKeyEx=lambda _, name, *args: nullcontext(
                user_environment if name == "Environment" else installation),
            QueryValueEx=query, SetValueEx=write, DeleteValue=lambda key, name: key.pop(name),
        )
        user32 = SimpleNamespace(SendMessageTimeoutW=lambda *args: None)
        with patch.dict(sys.modules, {"winreg": registry}), \
                patch("ctypes.windll", SimpleNamespace(user32=user32), create=True):
            cli_path.configure_windows_cli_path(target, refresh=True)
            self.assertEqual(user_environment["Path"], (original, 2))
            self.assertEqual(installation, {})
            cli_path.configure_windows_cli_path(target, remove=False)
            cli_path.configure_windows_cli_path(target, remove=False)
            self.assertEqual(user_environment["Path"], (f"{original};{target}", 2))
            self.assertEqual(installation["CLIPath"], (target, 1))
            user_environment["Path"] = (f"{original};{target};{trailing}", 2)
            cli_path.configure_windows_cli_path(relocated, refresh=True)
            self.assertEqual(user_environment["Path"], (f"{original};{relocated};{trailing}", 2))
            self.assertEqual(installation["CLIPath"], (relocated, 1))
            cli_path.configure_windows_cli_path(target, remove=True)
            self.assertEqual(user_environment["Path"], (f"{original};{relocated};{trailing}", 2))
            self.assertEqual(installation["CLIPath"], (relocated, 1))
            cli_path.configure_windows_cli_path(relocated.lower(), remove=True)
            self.assertEqual(user_environment["Path"], (f"{original};{trailing}", 2))
            self.assertEqual(installation, {})
            user_environment["Path"] = (f"{original};{target}", 2)
            cli_path.configure_windows_cli_path(target, remove=False)
            cli_path.configure_windows_cli_path(target, remove=True)
            self.assertEqual(user_environment["Path"], (f"{original};{target}", 2))

    @unittest.skipIf(os.name == "nt", "requires a POSIX shell")
    def test_bash_adds_a_working_quoted_launcher_and_preserves_existing_config(self):
        with TemporaryDirectory() as temp:
            home = Path(temp)
            executable = home / "AI-Defender's app"
            executable.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
            executable.chmod(0o755)
            profile = home / ".bash_profile"
            original = b"# existing config without trailing newline"
            profile.write_bytes(original)
            env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
            inherited = dict(env, PATH=f"{home}/.local/bin:{env['PATH']}")
            with patch.dict(os.environ, inherited, clear=True):
                cli_path.install_unix_cli(executable, home, "bash")
                cli_path.install_unix_cli(executable, home, "bash")
            self.assertTrue(profile.read_bytes().startswith(original))
            self.assertEqual(profile.read_bytes().count(b"# AI-Defender CLI"), 1)
            self.assertEqual((home / ".bashrc").read_bytes().count(b"# AI-Defender CLI"), 1)
            result = subprocess.run(
                ["bash", "--noprofile", "--norc", "-c", '. "$HOME/.bashrc"; aidefender-cli "a b"'],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertEqual(result.stdout.splitlines(), ["--cli", "a b"])
            cli_path.remove_unix_cli(home)
            cli_path.remove_unix_cli(home)
            self.assertEqual(profile.read_bytes(), original)
            self.assertEqual((home / ".bashrc").read_bytes(), b"")
            self.assertFalse((home / ".local/bin/aidefender-cli").exists())

    def test_remove_restores_old_and_custom_profiles_after_shell_changes(self):
        with TemporaryDirectory() as temp:
            home = Path(temp)
            original = b"# User configuration\n"
            legacy = home / ".bashrc"
            legacy.write_bytes(original + cli_path._shell_block(cli_path._POSIX_PATH))
            custom = home / "custom-zsh"
            custom.mkdir()
            zshrc = custom / ".zshrc"
            zshrc.write_bytes(original)
            other_setting = b"export USER_SETTING=preserve\n"
            env = {"PATH": "/usr/bin:/bin"}
            with patch.dict(os.environ, dict(env, ZDOTDIR=str(custom)), clear=True):
                cli_path.install_unix_cli(home / "test-app", home, "zsh")
            with zshrc.open("ab") as stream:
                stream.write(other_setting)
            with patch.dict(os.environ, env, clear=True):
                cli_path.install_unix_cli(home / "test-app", home, "fish")
                cli_path.remove_unix_cli(home)
            self.assertFalse((home / ".local/bin/aidefender-cli").exists())
            self.assertEqual(legacy.read_bytes(), original)
            self.assertEqual(zshrc.read_bytes(), original + other_setting)
            self.assertEqual((home / ".config/fish/conf.d/ai-defender.fish").read_bytes(), b"")

    def test_existing_unmanaged_launcher_is_preserved(self):
        with TemporaryDirectory() as temp:
            home = Path(temp)
            launcher = home / ".local/bin/aidefender-cli"
            launcher.parent.mkdir(parents=True)
            launcher.write_text("custom command", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                cli_path.install_unix_cli(home / "new-app", home, "bash")
            self.assertEqual(launcher.read_text(encoding="utf-8"), "custom command")
            self.assertFalse((home / ".bashrc").exists())

    def test_zsh_and_fish_select_user_configuration(self):
        with TemporaryDirectory() as temp, patch.dict(os.environ, {}, clear=True):
            home = Path(temp)
            self.assertEqual(cli_path._shell_files(home, "zsh")[0][0], home / ".zshrc")
            self.assertEqual(cli_path._shell_files(home, "fish")[0][0],
                             home / ".config/fish/conf.d/ai-defender.fish")
